//! `history` applies canonical `diff` semantics to consecutive comparable
//! observations. These tests pin ordinary adjacency, wider gap-qualified
//! brackets, run accounting, stable identity, and output-address round trips.

use serde_json::{Map, Value, json};
use uniscope::diff::diff_snapshots;
use uniscope::history;
use uniscope::log::{ControllerInfo, SCHEMA, Snapshot, config_projection, drift_basis, drift_hash};
use uniscope::ruleset::Ruleset;

const HR: u64 = 3_600_000;

fn snapshot(responses: Map<String, Value>, at_ms: u64) -> (u64, Snapshot) {
    let rs = Ruleset::embedded().expect("shipped default parses");
    let projection = config_projection(&responses, &rs);
    (
        at_ms,
        Snapshot {
            schema: SCHEMA,
            collector: "test".to_string(),
            controller: ControllerInfo {
                base_url: "https://192.0.2.1".to_string(),
                site_internal_name: "default".to_string(),
                version: None,
            },
            collected_at_ms: Some(at_ms),
            duration_ms: 1,
            drift_hash: drift_hash(&projection),
            drift_basis: drift_basis(&rs),
            withheld: std::collections::BTreeMap::new(),
            fetches: Vec::new(),
            responses,
        },
    )
}

fn snap(devices: Value, at_ms: u64) -> (u64, Snapshot) {
    let mut responses = Map::new();
    responses.insert("stat_device".to_string(), json!({ "data": devices }));
    snapshot(responses, at_ms)
}

fn ap(mac: &str, name: &str, port_name: &str) -> Value {
    json!({
        "mac": mac, "type": "uap", "name": name,
        "port_table": [{"port_idx": 5, "name": port_name}],
    })
}

#[test]
fn controller_version_runs_preserve_absence_and_repeated_boundaries() {
    let log: Vec<_> = [
        Some("10.5.67"),
        Some("10.5.67"),
        None,
        None,
        Some("10.5.67"),
        Some("10.6.101"),
        Some("10.5.67"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, version)| {
        let mut entry = snapshot(Map::new(), (100 + index as u64) * HR);
        entry.1.controller.version = version.map(str::to_string);
        entry
    })
    .collect();
    let h = history::build(&log, &Ruleset::embedded().unwrap());
    let runs = &h.controller_version_observation_runs;
    assert_eq!(
        runs.len(),
        5,
        "non-adjacent equal values were merged: {runs:#?}"
    );
    assert_eq!(
        runs.iter()
            .map(|run| run.recorded_version.as_deref())
            .collect::<Vec<_>>(),
        vec![
            Some("10.5.67"),
            None,
            Some("10.5.67"),
            Some("10.6.101"),
            Some("10.5.67")
        ]
    );
    assert_eq!(runs[0].snapshot_count, 2);
    assert_eq!(runs[0].first_snapshot_ms, 100 * HR);
    assert_eq!(runs[0].last_snapshot_ms, 101 * HR);
    assert_eq!(runs[1].snapshot_count, 2, "recorded absence was dropped");
    assert_eq!(runs[1].first_snapshot_ms, 102 * HR);
    assert_eq!(runs[1].last_snapshot_ms, 103 * HR);
    assert_eq!(
        runs.iter().map(|run| run.snapshot_count).sum::<usize>(),
        h.snapshots,
        "version runs do not partition the evaluated corpus"
    );
}

/// THE reason this verb exists. `diff` compares two endpoints, so a value that
/// changed and changed back is invisible to it. Measured on the live corpus:
/// `port_table[2].speed` went 10 → 1000 → 10 over three hours and appears
/// nowhere in `diff --since 96h`.
/// `history` and `check` both report the median snapshot interval. With an
/// even number of intervals it is the midpoint of the two middle values, not
/// the larger one.
#[test]
fn the_median_interval_averages_the_middle_pair() {
    let rs = Ruleset::embedded().unwrap();
    let device = || json!([ap("aa:bb:cc:dd:ee:01", "ap", "p")]);
    // Intervals 1_000 and 9_000: two of them, so the median is 5_000.
    let even = [
        snap(device(), 0),
        snap(device(), 1_000),
        snap(device(), 10_000),
    ];
    let h = history::build(&even, &rs);
    assert_eq!(h.median_interval_ms, Some(5_000));
    assert_eq!(h.longest_interval_ms, Some(9_000));

    // Controls: an odd count takes the middle value; one snapshot has none.
    let odd = [
        snap(device(), 0),
        snap(device(), 1_000),
        snap(device(), 10_000),
        snap(device(), 12_000),
    ];
    assert_eq!(history::build(&odd, &rs).median_interval_ms, Some(2_000));
    assert_eq!(
        history::build(&[snap(device(), 0)], &rs).median_interval_ms,
        None
    );
}

#[test]
fn a_round_trip_is_visible_to_history_and_invisible_to_diff() {
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snap(json!([ap("aa:01", "sw", "Data")]), 101 * HR),
        snap(json!([ap("aa:01", "sw", "PoE In")]), 102 * HR),
        snap(json!([ap("aa:01", "sw", "Data")]), 103 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();

    // The control that must come back negative: diff sees nothing.
    let (endpoint_changes, _) = diff_snapshots(&log[0].1, &log[3].1, &rs);
    assert!(
        endpoint_changes.is_empty(),
        "the fixture does not reproduce a round trip — diff can see it: {endpoint_changes:?}"
    );

    let h = history::build(&log, &rs);
    assert_eq!(h.addresses.len(), 1, "the round trip was not found");
    let t = &h.addresses[0].transitions;
    assert_eq!(t.len(), 2, "expected out and back: {t:?}");
    assert_eq!(t[0].to, Some(json!("PoE In")));
    assert_eq!(t[1].to, Some(json!("Data")));
    // The opening run must count the samples that preceded it, not 1. The first
    // generated run of this verb reported "held 1 sample, 0m" for every opening
    // transition because the run map was only seeded on first change.
    assert_eq!(t[0].held_samples, 2, "opening run miscounted: {:?}", t[0]);
    assert_eq!(t[0].held_span_ms, HR);
}

/// Under uninterrupted coverage, every endpoint-change address must appear in
/// the consecutive observations. This does not make history a global superset:
/// the surface/entity lapse fixtures below pin I28's different baseline rules.
#[test]
fn history_includes_endpoint_changes_under_uninterrupted_coverage() {
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snap(json!([ap("aa:01", "sw", "mid")]), 101 * HR),
        snap(json!([ap("aa:01", "sw", "PoE In")]), 102 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let (endpoint_changes, _) = diff_snapshots(&log[0].1, &log[2].1, &rs);
    assert!(!endpoint_changes.is_empty(), "fixture proves nothing");

    let h = history::build(&log, &rs);
    let seen: Vec<(String, Option<String>, String)> = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .map(|t| (t.surface.clone(), t.entity_key.clone(), t.path.clone()))
        .collect();
    for c in &endpoint_changes {
        let want = (c.surface.clone(), c.entity_key.clone(), c.path.clone());
        assert!(
            seen.contains(&want),
            "diff reports {want:?} and uninterrupted history does not"
        );
    }
}

/// Grouping on the DISPLAY name breaks when the display name is what changed.
/// Measured: a switch went
/// a switch renamed and renamed back within 72 seconds, and name-keyed
/// grouping split one address into two half-histories — hiding the round trip.
#[test]
fn a_renamed_entity_keeps_one_history() {
    let log = vec![
        snap(
            json!([{"mac": "aa:01", "type": "usw", "name": "sw"}]),
            100 * HR,
        ),
        snap(
            json!([{"mac": "aa:01", "type": "usw", "name": "sw-tmp"}]),
            101 * HR,
        ),
        snap(
            json!([{"mac": "aa:01", "type": "usw", "name": "sw"}]),
            102 * HR,
        ),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let name_addrs: Vec<_> = h
        .addresses
        .iter()
        .filter(|a| a.transitions.iter().any(|t| t.path == "name"))
        .collect();
    assert_eq!(
        name_addrs.len(),
        1,
        "the rename split into {} addresses: {:?}",
        name_addrs.len(),
        name_addrs.iter().map(|a| &a.address).collect::<Vec<_>>()
    );
    assert_eq!(name_addrs[0].transitions.len(), 2, "round trip lost");
}

/// Two devices in the corpus share one display name. Grouping must not
/// merge them, or one of two identical port renames is silently lost.
#[test]
fn two_devices_sharing_a_display_name_keep_separate_histories() {
    let log = vec![
        snap(
            json!([ap("aa:01", "AP IW", "Data"), ap("aa:02", "AP IW", "Data")]),
            100 * HR,
        ),
        snap(
            json!([
                ap("aa:01", "AP IW", "PoE In"),
                ap("aa:02", "AP IW", "PoE In")
            ]),
            101 * HR,
        ),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    assert_eq!(h.addresses.len(), 2, "two APs collapsed into one history");
    let mut keys: Vec<_> = h
        .addresses
        .iter()
        .filter_map(|a| a.entity_key.clone())
        .collect();
    keys.sort();
    assert_eq!(keys, vec!["aa:01", "aa:02"]);
}

/// A surface missing from one side is the COLLECTOR changing, not the network.
/// On the live corpus snapshot 1 fetched 8 endpoints and snapshot 2 fetched 9,
/// so `get_setting[radio_ai].enabled` "appearing" is instrument drift — and
/// rendering it as a transition would put a maximum-alarm row on the one field
/// this project exists to watch. `diff` already refuses to call it a change.
#[test]
fn an_endpoint_appearing_is_a_note_not_a_transition() {
    let with_setting = |at: u64, enabled: bool| {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": "aa:01", "type": "uap", "name": "ap"}]}),
        );
        responses.insert(
            "get_setting".to_string(),
            json!({"data": [{"key": "radio_ai", "enabled": enabled}]}),
        );
        let rs = Ruleset::embedded().unwrap();
        let projection = config_projection(&responses, &rs);
        (
            at,
            Snapshot {
                schema: SCHEMA,
                collector: "test".to_string(),
                controller: ControllerInfo {
                    base_url: "https://192.0.2.1".to_string(),
                    site_internal_name: "default".to_string(),
                    version: None,
                },
                collected_at_ms: Some(at),
                duration_ms: 1,
                drift_hash: drift_hash(&projection),
                drift_basis: drift_basis(&rs),
                withheld: std::collections::BTreeMap::new(),
                fetches: Vec::new(),
                responses,
            },
        )
    };
    let log = vec![
        snap(
            json!([{"mac": "aa:01", "type": "uap", "name": "ap"}]),
            100 * HR,
        ),
        with_setting(101 * HR, true),
        with_setting(102 * HR, false),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);

    let radio: Vec<_> = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .filter(|t| t.surface == "get_setting")
        .collect();
    // Exactly the real change, never the appearance.
    assert_eq!(radio.len(), 1, "expected only true→false: {radio:?}");
    assert_eq!(radio[0].from, Some(json!(true)));
    assert_eq!(radio[0].to, Some(json!(false)));
    assert!(
        h.notes.iter().any(|n| n.contains("get_setting")),
        "the coverage change must still be stated: {:?}",
        h.notes
    );
}

/// The round trip: an address the tool PRINTS must match when pasted back.
///
/// If `matches` glued the entity key onto the haystack unconditionally and
/// then anchored on the tail, a pattern ending in the address could never
/// match a row that has a key — and every row on the real corpus has one.
/// The tool would refuse the exact string it had just printed.
#[test]
fn an_address_the_tool_prints_matches_when_pasted_back() {
    let addr = "stat_device[AP IW].port_table[5].name";
    let key = Some("02:00:00:00:01:e8");
    // The bare address, which is what a reader copies from a row.
    assert!(history::matches(addr, addr, key), "bare address refused");
    // The key-suffixed form, which is what the row actually renders.
    assert!(history::matches(
        &format!("{addr}  (02:00:00:00:01:e8)"),
        addr,
        key
    ));
    // A trailing-anchored glob, the shape that was structurally impossible.
    assert!(history::matches("*port_table[5].name", addr, key));
    assert!(history::matches("*.name", addr, key));

    // THE CONTROL for the end anchor specifically — with a key present.
    // Deleting the anchor must fail this.
    assert!(!history::matches("*port_table[5].nam", addr, key));
    assert!(!history::matches("*.mac", addr, key));
}

#[test]
fn the_glob_anchors_at_both_ends() {
    let a = "stat_device[AP IW].port_table[5].name";
    assert!(history::matches("stat_device*", a, None));
    assert!(history::matches("*port_table[5].name", a, None));
    assert!(history::matches("stat_device*port_table*name", a, None));
    assert!(history::matches(a, a, None));
    assert!(history::matches("*(70:a7)", a, Some("70:a7")));
    // Controls: near misses must NOT match.
    assert!(!history::matches("stat_device*.channel", a, None));
    assert!(!history::matches("rest_wlanconf*", a, None));
    assert!(!history::matches("*port_table[6].name", a, None));
    // A pattern with no wildcard means EXACTLY this address. The loop enforced
    // prefix and the tail check enforced suffix, and those could be satisfied by
    // two DIFFERENT occurrences: matches("ab", "abab") was true.
    assert!(!history::matches("ab", "abab", None));
    assert!(!history::matches("stat_device", a, None));
    // An empty pattern is a caller mistake, not "match all 2,600 addresses".
    assert!(!history::matches("", a, None));
}

/// A filter naming a real, watched, perfectly STABLE address must report it,
/// not refuse it.
///
/// Searching only the addresses that moved would make the refusal — "matched
/// none of the N watched addresses" — a false statement, and would make
/// "watched across 76 snapshots and never observed to change" — the best
/// finding a change detector can produce, and the exact answer to "did my
/// channel move by itself?" — unrepresentable.
#[test]
fn a_watched_but_stable_address_is_a_finding_not_a_refusal() {
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snap(json!([ap("aa:01", "sw", "PoE In")]), 101 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);

    // `name` moved. `mac` and `type` were watched throughout and did not.
    assert!(h.addresses.iter().any(|a| a.address.contains("port_table")));
    let stable: Vec<&String> = h.stable.iter().map(|stable| &stable.address).collect();
    assert!(
        stable.iter().any(|address| address.ends_with(".type")),
        "a watched, unchanged address is missing from the stable set: {stable:?}"
    );
    // The control: an address that MOVED must not also appear as stable, or
    // every filter would match twice and the two categories would be noise.
    assert!(
        !stable
            .iter()
            .any(|address| address.contains("port_table[5].name")),
        "a moved address leaked into the stable set: {stable:?}"
    );
    // And the whole point: the stable set is not empty, so a filter over it can
    // return something other than an error.
    assert!(h.stable.len() > 1, "nothing watched: {stable:?}");
}

/// `within Xm` bounds an unknown, so it must never print SMALLER than the
/// truth.
///
/// A 3_599_768 ms window must not print `within 59m`: a reader
/// reconstructing that from the stated end gets a window one minute short at
/// its start — wrongly excluding a genuine corroborating event in that first
/// minute. SKILL.md tells the reader to do exactly that reconstruction ("an
/// event timestamp corroborates only if it falls within it"), so the rounding
/// direction is load-bearing.
#[test]
fn a_bracket_never_renders_narrower_than_it_is() {
    use uniscope::quiet::{fmt_bound_ms, fmt_span_ms};
    // A real pair, 0.4 seconds apart across the minute line.
    assert_eq!(fmt_bound_ms(3_599_768), "1h00m");
    assert_eq!(fmt_bound_ms(3_600_108), "1h01m");
    // Anything nonzero bounds at least a minute; a sub-minute unknown is not 0.
    assert_eq!(fmt_bound_ms(72_452), "2m");
    assert_eq!(fmt_bound_ms(1), "1m");
    assert_eq!(fmt_bound_ms(0), "0m");
    // The control: an exact multiple must NOT be inflated, or every bracket
    // grows by a minute and the bound stops being tight.
    assert_eq!(fmt_bound_ms(3_600_000), "1h00m");
    assert_eq!(fmt_bound_ms(120_000), "2m");

    // A measured span is a different job: it must not render nonzero as zero.
    assert_eq!(fmt_span_ms(0), "0m");
    // 72s is 1.2 minutes, so flooring a MEASURED span to 1m is honest.
    assert_eq!(fmt_span_ms(72_452), "1m");
    // Genuinely sub-minute must not become 0 — that is rule 3 in a costume.
    assert!(
        fmt_span_ms(31_000).starts_with("<1m"),
        "{}",
        fmt_span_ms(31_000)
    );
    assert_eq!(fmt_span_ms(1_182 * 60_000), "19h42m");
}

/// The surface-absence guard prevents a measured 2.5x overstatement of how
/// long a value was held. A fixture whose surface appears one snapshot before
/// its only change cannot test it: the guarded and unguarded formulas produce
/// the same number. The gap needs a surface absent for SEVERAL snapshots
/// before the address first moves.
#[test]
fn a_hold_does_not_count_snapshots_where_the_surface_was_absent() {
    let bare = |at: u64| snap(json!([{"mac": "aa:01", "type": "uap", "name": "ap"}]), at);
    let with_setting = |at: u64, enabled: bool| {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": "aa:01", "type": "uap", "name": "ap"}]}),
        );
        responses.insert(
            "get_setting".to_string(),
            json!({"data": [{"key": "radio_ai", "enabled": enabled}]}),
        );
        let rs = Ruleset::embedded().unwrap();
        let projection = config_projection(&responses, &rs);
        (
            at,
            Snapshot {
                schema: SCHEMA,
                collector: "test".to_string(),
                controller: ControllerInfo {
                    base_url: "https://192.0.2.1".to_string(),
                    site_internal_name: "default".to_string(),
                    version: None,
                },
                collected_at_ms: Some(at),
                duration_ms: 1,
                drift_hash: drift_hash(&projection),
                drift_basis: drift_basis(&rs),
                withheld: std::collections::BTreeMap::new(),
                fetches: Vec::new(),
                responses,
            },
        )
    };
    // FOUR snapshots with no `get_setting` at all, then three with it, and the
    // change on the last. Unguarded, the hold reaches back to snapshot 0 and
    // reports 6 samples over 6h; the truth is 2 samples over 1h.
    let log = vec![
        bare(100 * HR),
        bare(101 * HR),
        bare(102 * HR),
        bare(103 * HR),
        with_setting(104 * HR, true),
        with_setting(105 * HR, true),
        with_setting(106 * HR, false),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let t = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .find(|t| t.surface == "get_setting")
        .expect("the true→false change must be reported");

    assert_eq!(t.from, Some(json!(true)));
    assert_eq!(
        t.held_samples, 2,
        "counted snapshots where get_setting was never fetched: {t:?}"
    );
    // Two samples an hour apart span ONE hour, not two.
    assert_eq!(
        t.held_span_ms, HR,
        "the hold spans back into a period the surface did not exist: {t:?}"
    );
}

/// A missing surface breaks continuity; it is not a sample of the last value.
///
/// If the run-extension loop incremented every tracked address whenever it
/// did not change, then when `stat_device` vanished the history accountant
/// would count that missing snapshot as if it had observed every prior
/// value.
#[test]
fn a_coverage_gap_breaks_an_existing_value_run() {
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snap(json!([ap("aa:01", "sw", "PoE In")]), 101 * HR),
        snapshot(Map::new(), 102 * HR),
        snap(json!([ap("aa:01", "sw", "PoE In")]), 103 * HR),
        snap(json!([ap("aa:01", "sw", "Uplink")]), 104 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let t = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .find(|t| t.path == "port_table[5].name" && t.to == Some(json!("Uplink")))
        .expect("the post-gap transition must be reported");

    assert_eq!(t.from, Some(json!("PoE In")));
    assert_eq!(
        t.held_samples, 1,
        "a missing surface was counted as an observation: {t:?}"
    );
    assert_eq!(
        t.held_span_ms, 0,
        "the hold crossed a period with no observation: {t:?}"
    );
    assert!(
        h.notes.iter().any(|n| n.contains("stat_device")),
        "the fixture must exercise a stated coverage gap: {:?}",
        h.notes
    );
}

/// Address presence, not merely endpoint presence, defines continuity. The
/// reset must not retain every run merely because its surface exists; a
/// fixture that only ever removes the whole surface cannot tell the two
/// apart.
#[test]
fn an_entity_gap_breaks_its_runs_while_the_surface_remains() {
    let keeper = ap("cc:03", "still-here", "Data");
    let both = |a_port: &str| json!([ap("aa:01", "comes-back", a_port), keeper.clone()]);
    let log = vec![
        snap(both("Data"), 100 * HR),
        snap(both("PoE In"), 101 * HR),
        snap(json!([keeper]), 102 * HR),
        snap(both("PoE In"), 103 * HR),
        snap(both("Uplink"), 104 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let t = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .find(|t| {
            t.entity_key.as_deref() == Some("aa:01")
                && t.path == "port_table[5].name"
                && t.to == Some(json!("Uplink"))
        })
        .expect("the returned entity's later transition must be reported");

    assert_eq!(t.held_samples, 1, "entity absence did not reset: {t:?}");
    assert_eq!(t.held_span_ms, 0, "entity absence did not reset: {t:?}");
    // Control: the endpoint stayed present in every snapshot; this is not a
    // duplicate of the whole-surface fixture above.
    assert!(
        log.iter()
            .all(|(_, s)| s.responses.contains_key("stat_device"))
    );
}

fn wlans(rows: Value, time: u64) -> (u64, Snapshot) {
    let mut responses = Map::new();
    responses.insert("rest_wlanconf".into(), json!({"data": rows}));
    snapshot(responses, time)
}

#[test]
fn anonymous_additions_remain_separately_addressable() {
    // In these synthetic rows an ssid is a display label, not a stable key.
    let log = [
        wlans(json!([]), HR),
        wlans(json!([{"ssid": "A"}, {"ssid": "B"}]), 2 * HR),
    ];
    let h = history::build(&log, &Ruleset::embedded().unwrap());
    assert_eq!(h.addresses.len(), 2);
    for (entry, ssid) in h.addresses.iter().zip(["A", "B"]) {
        assert_eq!(
            entry.address,
            format!("rest_wlanconf[{ssid}].(object added)")
        );
        assert!(entry.entity_key.is_none());
        assert_eq!(entry.transitions.len(), 1);
    }
}

#[test]
fn anonymous_fields_are_neither_stable_nor_claimable() {
    let rs = Ruleset::embedded().unwrap();
    let rows = |enabled: bool| {
        json!([
            {"ssid": "A", "enabled": enabled},
            {"_id": "w2", "ssid": "B", "enabled": true}
        ])
    };
    let log = [wlans(rows(false), HR), wlans(rows(true), 2 * HR)];
    let h = history::build(&log, &rs);
    let stable: Vec<_> = h
        .stable
        .iter()
        .filter(|a| a.address.ends_with(".enabled"))
        .map(|a| a.address.as_str())
        .collect();
    assert_eq!(stable, ["rest_wlanconf[B].enabled"]);

    let claims = uniscope::diff::claimable_addresses(&log[0].1.responses, &rs);
    let entities: Vec<_> = claims
        .iter()
        .filter(|(_, _, _, path)| path == "enabled")
        .map(|(_, entity, _, _)| entity.as_deref())
        .collect();
    assert_eq!(entities, [Some("B")]);
}

/// A field cannot have held a value before its stable entity existed.
///
/// A whole-row addition is represented by the synthetic `(object added)` path,
/// while later field edits use their real paths. The old lazy run seed keyed on
/// the synthetic event, so the first real field edit missed it and fell back to
/// the surface's first snapshot — four samples for an entity observed twice.
#[test]
fn a_mid_log_entity_starts_its_field_run_when_it_appears() {
    let only_a = json!([ap("aa:01", "sw-a", "Data")]);
    let with_b = |b_port: &str| json!([ap("aa:01", "sw-a", "Data"), ap("bb:02", "sw-b", b_port)]);
    let log = vec![
        snap(only_a.clone(), 100 * HR),
        snap(only_a, 101 * HR),
        snap(with_b("Data"), 102 * HR),
        snap(with_b("Data"), 103 * HR),
        snap(with_b("Uplink"), 104 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let t = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .find(|t| {
            t.entity_key.as_deref() == Some("bb:02")
                && t.path == "port_table[5].name"
                && t.to == Some(json!("Uplink"))
        })
        .expect("the added entity's later field transition must be reported");

    assert_eq!(t.from, Some(json!("Data")));
    assert_eq!(
        t.held_samples, 2,
        "the field run began before its entity existed: {t:?}"
    );
    assert_eq!(
        t.held_span_ms, HR,
        "the field span began before its entity existed: {t:?}"
    );
}

/// A field-level disappearance is itself the transition, not a coverage gap.
/// Its prior run ends at the older snapshot and must be read before the absent
/// address is removed from the run map.
#[test]
fn a_removed_field_preserves_its_prior_observed_run() {
    let without_port_name = json!([{
        "mac": "aa:01",
        "type": "uap",
        "name": "sw",
        "port_table": [{"port_idx": 5}],
    }]);
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snap(json!([ap("aa:01", "sw", "Data")]), 101 * HR),
        snap(json!([ap("aa:01", "sw", "Data")]), 102 * HR),
        snap(without_port_name, 103 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let t = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .find(|t| t.path == "port_table[5].name" && t.to.is_none())
        .expect("the field disappearance must be reported");

    assert_eq!(t.from, Some(json!("Data")));
    assert_eq!(
        t.held_samples, 3,
        "the prior run was discarded before the removal was recorded: {t:?}"
    );
    assert_eq!(t.held_span_ms, 2 * HR);
}

/// I28's proven hole: adjacent diffs cannot compare through a surface lapse,
/// even though the two consecutive observations establish a value difference.
#[test]
fn a_value_change_across_a_surface_lapse_is_reported_once() {
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snapshot(Map::new(), 101 * HR),
        snapshot(Map::new(), 102 * HR),
        snap(json!([ap("aa:01", "sw", "Uplink")]), 103 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let rows: Vec<_> = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .filter(|t| t.entity_key.as_deref() == Some("aa:01") && t.path == "port_table[5].name")
        .collect();

    assert_eq!(
        rows.len(),
        1,
        "known Data→Uplink difference was lost: {h:#?}"
    );
    let t = rows[0];
    assert_eq!(t.from, Some(json!("Data")));
    assert_eq!(t.to, Some(json!("Uplink")));
    assert_eq!((t.after_ms, t.before_ms), (100 * HR, 103 * HR));
    let wire = serde_json::to_value(t).unwrap();
    assert_eq!(wire["intervening_unobserved_snapshots"], 2);

    // Control: endpoint diff sees the same address. History must never report a
    // quieter changed-address set merely because the middle fetch was absent.
    let (endpoint, _) = diff_snapshots(&log[0].1, &log[3].1, &rs);
    assert_eq!(endpoint.len(), 1, "fixture proves no endpoint difference");
    assert_eq!(endpoint[0].path, t.path);
}

/// Equal observations around a lapse prove no transition, not complete
/// stability. The longest per-address interval is the maximum, not merely the
/// newest interval — the latter can be much shorter after coverage resumes.
#[test]
fn equal_values_across_a_lapse_forfeit_the_all_snapshots_claim() {
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snapshot(Map::new(), 101 * HR),
        snap(json!([ap("aa:01", "sw", "Data")]), 105 * HR),
        snap(json!([ap("aa:01", "sw", "Data")]), 106 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    assert!(
        !h.addresses
            .iter()
            .any(|a| a.address == "stat_device[sw].port_table[5].name"),
        "equal endpoint observations became a fabricated transition"
    );
    let stable = h
        .stable
        .iter()
        .map(|s| serde_json::to_value(s).unwrap())
        .find(|stable| stable.get("address") == Some(&json!("stat_device[sw].port_table[5].name")))
        .expect("the current unchanged address must remain filterable");
    assert_eq!(stable["observed_snapshots"], 3);
    assert_eq!(h.snapshots, 4, "top-level corpus is the denominator");
    assert_eq!(stable["first_observed_ms"], 100 * HR);
    assert_eq!(stable["last_observed_ms"], 106 * HR);
    assert_eq!(stable["longest_observation_interval_ms"], 5 * HR);
}

/// A trailing gap is not evidence that a previously observed stable address
/// ceased to exist. It remains filterable with its last observation exposed.
#[test]
fn a_trailing_entity_lapse_preserves_the_observed_stable_address() {
    let keeper = ap("cc:03", "still-here", "Data");
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data"), keeper.clone()]), 100 * HR),
        snap(json!([ap("aa:01", "sw", "Data"), keeper.clone()]), 101 * HR),
        snap(json!([keeper]), 102 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let stable = h
        .stable
        .iter()
        .find(|stable| stable.address == "stat_device[sw].port_table[5].name")
        .expect("trailing unobserved coverage made a real address nonexistent");

    assert_eq!(stable.observed_snapshots, 2);
    assert_eq!(stable.first_observed_ms, 100 * HR);
    assert_eq!(stable.last_observed_ms, 101 * HR);
    assert_eq!(h.snapshots, 3);
}

/// Entity absence is not endpoint absence: the surface remains observed and
/// emits row lifecycle events, while the same stable key still permits a
/// qualified leaf comparison when it returns.
#[test]
fn a_same_key_entity_change_across_its_absence_is_reported_once() {
    let keeper = ap("cc:03", "still-here", "Data");
    let log = vec![
        snap(
            json!([ap("aa:01", "comes-back", "Data"), keeper.clone()]),
            100 * HR,
        ),
        snap(json!([keeper.clone()]), 101 * HR),
        snap(
            json!([ap("aa:01", "comes-back", "Uplink"), keeper]),
            102 * HR,
        ),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let rows: Vec<_> = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .filter(|t| t.entity_key.as_deref() == Some("aa:01") && t.path == "port_table[5].name")
        .collect();

    assert_eq!(
        rows.len(),
        1,
        "same-key leaf comparison missing or duplicated: {h:#?}"
    );
    assert_eq!(rows[0].from, Some(json!("Data")));
    assert_eq!(rows[0].to, Some(json!("Uplink")));
    assert_eq!(
        serde_json::to_value(rows[0]).unwrap()["intervening_unobserved_snapshots"],
        1
    );
}

/// Field absence beneath a present stable entity is an observed `None`, not a
/// collector gap. It remains the canonical diff's two ordinary transitions.
#[test]
fn field_absence_inside_a_present_entity_is_not_a_coverage_lapse() {
    let without_port_name = json!([{
        "mac": "aa:01",
        "type": "uap",
        "name": "sw",
        "port_table": [{"port_idx": 5}],
    }]);
    let log = vec![
        snap(json!([ap("aa:01", "sw", "Data")]), 100 * HR),
        snap(without_port_name.clone(), 101 * HR),
        snap(without_port_name, 102 * HR),
        snap(json!([ap("aa:01", "sw", "Uplink")]), 103 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let rows: Vec<_> = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .filter(|t| t.entity_key.as_deref() == Some("aa:01") && t.path == "port_table[5].name")
        .collect();

    assert_eq!(
        rows.len(),
        2,
        "field absence was collapsed into a gap: {rows:#?}"
    );
    assert_eq!(
        (rows[0].from.clone(), rows[0].to.clone()),
        (Some(json!("Data")), None)
    );
    assert_eq!(
        (rows[1].from.clone(), rows[1].to.clone()),
        (None, Some(json!("Uplink")))
    );
    for row in &rows {
        assert_eq!(
            serde_json::to_value(row).unwrap()["intervening_unobserved_snapshots"],
            0
        );
    }
    assert_eq!(rows[1].held_samples, 2, "both observed None values count");
    assert_eq!(rows[1].held_span_ms, HR);
}

/// If a surface returns without an entity previously observed on it, that
/// departure is known. Endpoint absence in the middle widens the bracket; it
/// does not erase the canonical row-removal fact.
#[test]
fn an_entity_departure_across_a_surface_lapse_is_reported() {
    let log = vec![
        snap(
            json!([
                ap("aa:01", "departed", "Data"),
                ap("cc:03", "still-here", "Data")
            ]),
            100 * HR,
        ),
        snapshot(Map::new(), 101 * HR),
        snap(json!([ap("cc:03", "still-here", "Data")]), 102 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    let rows: Vec<_> = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .filter(|t| t.entity_key.as_deref() == Some("aa:01"))
        .collect();

    assert_eq!(
        rows.len(),
        1,
        "departure was lost or expanded into leaves: {h:#?}"
    );
    assert_eq!(rows[0].path, "(object removed)");
    assert_eq!((rows[0].after_ms, rows[0].before_ms), (100 * HR, 102 * HR));
    assert_eq!(rows[0].intervening_unobserved_snapshots, 1);
}

/// A row first seen when its surface returns has no observed prior absence: it
/// may have arrived anywhere inside the blind interval. This is deliberately
/// asymmetric with a row observed before the gap and absent after it.
#[test]
fn a_new_entity_after_a_surface_lapse_establishes_a_baseline() {
    let log = vec![
        snap(json!([ap("cc:03", "still-here", "Data")]), 100 * HR),
        snapshot(Map::new(), 101 * HR),
        snap(
            json!([
                ap("aa:01", "first-seen", "Uplink"),
                ap("cc:03", "still-here", "Data")
            ]),
            102 * HR,
        ),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);

    assert!(
        !h.addresses
            .iter()
            .flat_map(|address| &address.transitions)
            .any(|transition| transition.entity_key.as_deref() == Some("aa:01")),
        "a first observation across blind coverage became a change: {h:#?}"
    );
    assert!(
        !h.stable
            .iter()
            .any(|stable| stable.entity_key.as_deref() == Some("aa:01")),
        "one observation was mislabeled stable: {h:#?}"
    );
    let baseline = h
        .baselines
        .iter()
        .find(|baseline| {
            baseline.entity_key.as_deref() == Some("aa:01")
                && baseline.address.ends_with("port_table[5].name")
        })
        .expect("first observation did not remain filterable as a baseline");
    assert_eq!(baseline.observed_snapshots, 1);
    assert_eq!(baseline.first_observed_ms, 102 * HR);
    assert_eq!(baseline.last_observed_ms, 102 * HR);
    assert_eq!(baseline.longest_observation_interval_ms, None);
}

/// Gap bridging must remain a caller of the canonical diff, not a raw-value
/// cache with a second safety boundary. The transition is useful; its secret
/// endpoints are not reportable in either structured or human consumers.
#[test]
fn a_gap_spanning_secret_change_remains_redacted() {
    // `x_passphrase` is omitted by `[scrub]`; `[output]` independently redacts
    // surviving `*key*` / opaque fields across returning-carrier gaps.
    let wlan = |pub_key: &str, psk: &str| {
        let mut responses = Map::new();
        responses.insert(
            "rest_wlanconf".to_string(),
            json!({"data": [{
                "_id": "wlan-1",
                "name": "private",
                "wireguard_public_key": pub_key,
                "x_passphrase": psk
            }]}),
        );
        responses
    };
    let log = vec![
        snapshot(wlan("old-pub-key", "old-secret"), 110 * HR),
        snapshot(Map::new(), 111 * HR),
        snapshot(wlan("new-pub-key", "new-secret"), 112 * HR),
    ];
    let rs = Ruleset::embedded().unwrap();
    let h = history::build(&log, &rs);
    assert!(
        !h.addresses
            .iter()
            .any(|a| a.address.contains("x_passphrase")),
        "x_passphrase must be omitted by scrub"
    );
    let transition = h
        .addresses
        .iter()
        .flat_map(|address| address.transitions.iter())
        .find(|transition| transition.path == "wireguard_public_key")
        .expect("output-redacted change remains nameable");

    assert_eq!(transition.intervening_unobserved_snapshots, 1);
    assert_eq!(
        transition.from,
        Some(json!("<redacted: secret value changed>"))
    );
    assert_eq!(
        transition.to,
        Some(json!("<redacted: secret value changed>"))
    );
    let serialized = serde_json::to_string(&h).unwrap();
    assert!(
        !serialized.contains("old-secret"),
        "old secret leaked: {serialized}"
    );
    assert!(
        !serialized.contains("new-secret"),
        "new secret leaked: {serialized}"
    );
}

#[test]
fn empty_history_filter_matches_nothing_even_empty_address() {
    assert!(!history::matches("", "", None));
    assert!(!history::matches("", "stat_device[ap].name", None));
}

#[test]
fn identical_projection_runs_preserve_meta_notes_self_notes_and_lapse_bridges() {
    let rs = Ruleset::embedded().unwrap();

    let make_responses = |port_name: &str, dropped_count: u64, dup_rows: bool| {
        let mut responses = Map::new();
        let rows = if dup_rows {
            json!([
                {"mac": "aa:01", "type": "usw", "name": "sw", "port_table": [{"port_idx": 5, "name": port_name}]},
                {"mac": "aa:01", "type": "usw", "name": "sw", "port_table": [{"port_idx": 5, "name": port_name}]}
            ])
        } else {
            json!([
                {"mac": "aa:01", "type": "usw", "name": "sw", "port_table": [{"port_idx": 5, "name": port_name}]}
            ])
        };
        responses.insert("stat_device".to_string(), json!({"data": rows}));
        responses.insert(
            "get_setting".to_string(),
            json!({
                "data": [{"key": "auto_speedtest", "enabled": false}],
                "uniscope_projection": {
                    "allowlist": ["auto_speedtest"],
                    "dropped_keys": dropped_count
                }
            }),
        );
        responses
    };

    // Pure 2-snapshot identical run with `dup_rows = true` (zero Case B diffs):
    // pins `state.self_notes_emitted` directly!
    let pure_same = vec![
        snapshot(make_responses("Data", 1, true), 118 * HR),
        snapshot(make_responses("Data", 1, true), 119 * HR),
    ];
    let h_same = history::build(&pure_same, &rs);
    assert!(
        h_same
            .notes
            .iter()
            .any(|n| n.contains("stat_device: duplicate row identities present")),
        "pure identical-projection run must still emit self-diff surface notes: {:?}",
        h_same.notes
    );

    // Run of 3 identical config projections where:
    // - `stat_device` carries duplicate row identities (must emit `self_notes` once),
    // - `get_setting.uniscope_projection` moves between h1 and h2 (must emit `projection_meta_moved_note`),
    // - followed by a 1-snapshot surface lapse at h3 and a return with a changed value at h4
    //   (`held_samples` before the lapse MUST be 3, proving `is_run_end` updated `last_carrier_seen` to index 2!).
    let log = vec![
        snapshot(make_responses("Data", 1, true), 120 * HR),
        snapshot(make_responses("Data", 1, true), 121 * HR),
        snapshot(make_responses("Data", 2, true), 122 * HR),
        snapshot(Map::new(), 123 * HR),
        snapshot(make_responses("Uplink", 2, false), 124 * HR),
    ];

    let h = history::build(&log, &rs);
    assert!(
        h.notes
            .iter()
            .any(|n| n.contains("get_setting: projection metadata moved")),
        "identical-projection fast path must still check raw get_setting.uniscope_projection: {:?}",
        h.notes
    );
    assert!(
        h.notes
            .iter()
            .any(|n| n.contains("stat_device: duplicate row identities present")),
        "identical-projection fast path must still emit self-diff surface notes: {:?}",
        h.notes
    );
    let tr = h
        .addresses
        .iter()
        .flat_map(|a| a.transitions.iter())
        .find(|t| t.path == "port_table[5].name")
        .expect("bridged transition recorded");
    assert_eq!(tr.after_ms, 122 * HR);
    assert_eq!(tr.before_ms, 124 * HR);
    assert_eq!(tr.held_samples, 3);
    assert_eq!(tr.held_span_ms, 2 * HR);
    assert_eq!(tr.intervening_unobserved_snapshots, 1);
}
