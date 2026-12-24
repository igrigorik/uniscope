//! Historical alternate-AP signal candidates.
//!
//! Synthetic fixtures pin that historical AP-side readings are candidates, not
//! proof of a client's location or downlink view.

use std::fs;

use serde_json::{Map, Value, json};
use uniscope::check::{Confidence, Severity, SleClass, Subject};
use uniscope::log::{FetchOutcome, FetchRecord};
use uniscope::ruleset::Ruleset;
use uniscope::series::{
    AP_SIGNAL_SPEC, CPU_SPEC, METRIC_CLIENT_AP_SIGNAL, SeriesInput, SourceKind, build_from,
};

mod common;

const RULE: &str = "roaming.client_alternate_ap_observed";
const CLIENT: &str = "02:00:00:00:00:01";
const OTHER: &str = "02:00:00:00:00:02";
const THIRD: &str = "02:00:00:00:00:03";
const AP_A: &str = "02:00:00:00:01:0a";
const AP_B: &str = "02:00:00:00:01:0b";
const AP_C: &str = "02:00:00:00:01:0c";
const AP_D: &str = "02:00:00:00:01:0d";
const HOUR_MS: u64 = 3_600_000;
const STAMPS: [&str; 4] = ["sample-a", "sample-b", "sample-c", "sample-d"];
const HASHES: [&str; 4] = ["hash-a", "hash-b", "hash-c", "hash-d"];

fn station(mac: &str, ap: Option<&str>, signal: Option<f64>, rate: Option<f64>) -> Value {
    let mut row = json!({"mac": mac, "name": "test client"});
    if let Some(ap) = ap {
        row["ap_mac"] = json!(ap);
    }
    if let Some(signal) = signal {
        row["signal"] = json!(signal);
    }
    if let Some(rate) = rate {
        row["rx_rate"] = json!(rate);
    }
    row
}

fn stations(rows: Vec<Value>) -> Map<String, Value> {
    Map::from_iter([("stat_sta".to_string(), json!({"data": rows}))])
}

fn healthy(ap: &str, signal: f64) -> Value {
    station(CLIENT, Some(ap), Some(signal), Some(240_000.0))
}

fn inputs<'a>(samples: &'a [Map<String, Value>]) -> Vec<SeriesInput<'a>> {
    samples
        .iter()
        .enumerate()
        .map(|(i, responses)| SeriesInput {
            frame: None,
            stamp: STAMPS[i],
            integrity_hash: Some(HASHES[i]),
            collected_at_ms: Some((i as u64 + 1) * HOUR_MS),
            responses,
            fetches: &[],
        })
        .collect()
}

fn run(samples: &[Map<String, Value>], ruleset: &Ruleset) -> uniscope::check::CheckReport {
    uniscope::check::run_rules_over_log(&inputs(samples), ruleset)
}

fn one_series(
    responses: &Map<String, Value>,
    subject: &str,
    spec: &uniscope::series::MetricSpec,
) -> uniscope::series::Series {
    build_from(&inputs(std::slice::from_ref(responses)), subject, spec)
}

fn finding<'a>(
    report: &'a uniscope::check::CheckReport,
    client: &str,
) -> Option<&'a uniscope::check::Finding> {
    report.findings.iter().find(|finding| {
        finding.rule == RULE
            && matches!(&finding.subject, Subject::Client { mac, .. } if mac == client)
    })
}

fn refusal_reason(report: &uniscope::check::CheckReport) -> &str {
    &report
        .indeterminate
        .iter()
        .find(|item| item.rule == RULE)
        .expect("site-scoped Roaming refusal")
        .reason
}

fn ruleset_from_text(text: &str) -> (Ruleset, std::path::PathBuf) {
    let dir = common::unique_scratch("roaming-ruleset");
    let path = dir.join("config.toml");
    fs::write(&path, text).unwrap();
    (Ruleset::load(Some(&path)).unwrap(), dir)
}

fn assert_completed_no_match(samples: &[Map<String, Value>], ruleset: &Ruleset) {
    let report = run(samples, ruleset);
    assert!(finding(&report, CLIENT).is_none());
    assert!(report.rules_evaluated.contains(RULE));
    assert!(!report.indeterminate.iter().any(|item| item.rule == RULE));
}

#[test]
fn ap_signal_series_separates_physical_observer_from_artifact_provenance() {
    let samples = vec![
        stations(vec![station(CLIENT, Some(AP_A), Some(-78.0), None)]),
        stations(vec![station(CLIENT, Some(AP_B), Some(-72.0), None)]),
    ];
    let series = build_from(&inputs(&samples), CLIENT, &AP_SIGNAL_SPEC);

    assert_eq!(series.schema, 3);
    assert_eq!(series.metric, METRIC_CLIENT_AP_SIGNAL);
    assert_eq!(series.source, SourceKind::SnapshotSampled);
    assert_eq!(AP_SIGNAL_SPEC.observer_field, Some("ap_mac"));
    assert_eq!(
        series
            .points
            .iter()
            .map(|point| point.observer.as_deref())
            .collect::<Vec<_>>(),
        vec![Some(AP_A), Some(AP_B)]
    );
    assert_eq!(series.points[0].from_snapshot, "sample-a");
    assert_eq!(
        series.points[0].from_snapshot_integrity_hash.as_deref(),
        Some("hash-a")
    );
    let json = serde_json::to_value(&series).unwrap();
    assert_eq!(json["points"][0]["observer"], AP_A);

    let human = uniscope::series::render_human(&series);
    assert!(
        human.contains(&format!("observer {AP_A}")) && human.contains("from sample-a (hash-a)"),
        "observer and provenance collapsed in: {human}"
    );

    // Equal values from different observers at one point label conflict; an
    // artifact hash cannot choose which physical vantage supplied the point.
    let same_label_samples = vec![
        stations(vec![station(CLIENT, Some(AP_A), Some(-72.0), None)]),
        stations(vec![station(CLIENT, Some(AP_B), Some(-72.0), None)]),
    ];
    let mut same_label_inputs = inputs(&same_label_samples);
    same_label_inputs[1].collected_at_ms = Some(HOUR_MS);
    let conflict = build_from(&same_label_inputs, CLIENT, &AP_SIGNAL_SPEC);
    assert!(conflict.points.is_empty());
    assert!(
        conflict
            .notes
            .iter()
            .any(|note| note.contains("co-temporal values conflicted"))
    );

    // Schema 3 makes no-observer explicit for existing metrics.
    let cpu = Map::from_iter([(
        "stat_device".to_string(),
        json!({"data": [{"mac": AP_A, "system-stats": {"cpu": "10"}}]}),
    )]);
    let cpu_series = one_series(&cpu, AP_A, &CPU_SPEC);
    assert_eq!(CPU_SPEC.observer_field, None);
    let cpu_json = serde_json::to_value(&cpu_series).unwrap();
    assert_eq!(cpu_json["points"][0]["observer"], Value::Null);
    assert!(!uniscope::series::render_human(&cpu_series).contains("observer "));
}

#[test]
fn roaming_edges_fire_once_and_ties_keep_every_ap_in_stable_order() {
    // Median-of-one is allowed only when its count stays visible.
    let samples = vec![
        stations(vec![station(CLIENT, Some(AP_B), Some(-72.0), None)]),
        stations(vec![station(CLIENT, Some(AP_D), Some(-66.0), None)]),
        stations(vec![station(CLIENT, Some(AP_A), Some(-72.0), None)]),
        stations(vec![station(CLIENT, Some(AP_C), Some(-66.0), None)]),
    ];
    let report = run(&samples, &Ruleset::embedded().unwrap());
    let candidates: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.rule == RULE)
        .collect();
    assert_eq!(
        candidates.len(),
        1,
        "one qualifying client must produce exactly one candidate"
    );
    let candidate = candidates[0];
    assert_eq!(candidate.sle, SleClass::Roaming);
    assert_eq!(candidate.severity, Severity::Info);
    assert_eq!(candidate.confidence, Confidence::Low);
    assert!(
        candidate.summary.contains("gap 6.0 dB"),
        "{}",
        candidate.summary
    );
    assert!(
        candidate.summary.contains(&format!("[{AP_A}, {AP_B}]"))
            && candidate.summary.contains(&format!("[{AP_C}, {AP_D}]")),
        "tied APs were lost or not MAC-sorted: {}",
        candidate.summary
    );
    let evidence = format!("{:?}", candidate.evidence());
    for ap in [AP_A, AP_B, AP_C, AP_D] {
        assert!(evidence.contains(ap), "{ap} absent from {evidence}");
    }
    assert!(
        candidate
            .evidence()
            .iter()
            .filter(|e| e.name.starts_with("weak AP") || e.name.starts_with("strong AP"))
            .all(|e| e.value.contains("1 sample") && e.value.contains("1970-01-01T")),
        "median-of-one counts or exact spans are absent: {evidence}"
    );
    assert!(!candidate.summary.contains("sustained"));
}

#[test]
fn absolute_weak_gate_and_relative_delta_both_bound_the_candidate_list() {
    let rs = Ruleset::embedded().unwrap();

    // A 20 dB gap still fails when its weak side is above -72 dBm.
    let strong_but_not_weak = vec![
        stations(vec![station(CLIENT, Some(AP_A), Some(-65.0), None)]),
        stations(vec![station(CLIENT, Some(AP_B), Some(-45.0), None)]),
    ];
    assert_completed_no_match(&strong_but_not_weak, &rs);

    let small_gap = vec![
        stations(vec![station(CLIENT, Some(AP_A), Some(-78.0), None)]),
        stations(vec![station(CLIENT, Some(AP_B), Some(-73.0), None)]),
    ];
    assert_completed_no_match(&small_gap, &rs);

    // Control: equality at both edges fires.
    let both_edges = vec![
        stations(vec![station(CLIENT, Some(AP_A), Some(-72.0), None)]),
        stations(vec![station(CLIENT, Some(AP_B), Some(-66.0), None)]),
    ];
    assert!(finding(&run(&both_edges, &rs), CLIENT).is_some());
}

#[test]
fn roaming_thresholds_are_independent_optional_and_fingerprinted() {
    let samples = vec![
        stations(vec![station(CLIENT, Some(AP_A), Some(-78.0), None)]),
        stations(vec![station(CLIENT, Some(AP_B), Some(-72.0), None)]),
    ];
    let base = Ruleset::embedded().unwrap();
    assert_eq!(base.thresholds.roaming_weak_signal_dbm(), -72.0);
    assert_eq!(base.thresholds.roaming_signal_delta_db(), 6.0);
    assert!(finding(&run(&samples, &base), CLIENT).is_some());

    let (larger_gap, d1) = ruleset_from_text("[thresholds]\nroaming_signal_delta_db = 7.0\n");
    assert!(finding(&run(&samples, &larger_gap), CLIENT).is_none());
    assert_ne!(base.fingerprint(), larger_gap.fingerprint());
    assert!(larger_gap.basis_lines().iter().any(|line| {
        line.contains("roaming_weak_signal_dbm = -72")
            && line.contains("roaming_signal_delta_db = 7")
    }));

    let (lower_floor, d2) = ruleset_from_text("[thresholds]\nroaming_weak_signal_dbm = -79.0\n");
    assert!(finding(&run(&samples, &lower_floor), CLIENT).is_none());
    assert_ne!(base.fingerprint(), lower_floor.fingerprint());

    // Coverage cannot retune Roaming; omitted Roaming keys retain defaults.
    let (coverage_only, d3) = ruleset_from_text("[thresholds]\nclient_signal_dbm = -1.0\n");
    assert!(finding(&run(&samples, &coverage_only), CLIENT).is_some());
    assert_eq!(
        coverage_only.thresholds.roaming_weak_signal_dbm(),
        base.thresholds.roaming_weak_signal_dbm()
    );
    assert_eq!(
        coverage_only.thresholds.roaming_signal_delta_db(),
        base.thresholds.roaming_signal_delta_db()
    );

    for dir in [d1, d2, d3] {
        fs::remove_dir_all(dir).ok();
    }
}

#[test]
fn unassessable_clients_are_one_site_refusal_with_reason_counts() {
    let samples = vec![
        stations(vec![
            station(CLIENT, None, Some(-80.0), None),
            station(THIRD, Some(AP_A), None, None),
            station(OTHER, Some(AP_A), Some(-80.0), None),
        ]),
        stations(vec![station(OTHER, Some(AP_A), Some(-79.0), None)]),
    ];
    let report = run(&samples, &Ruleset::embedded().unwrap());
    let refusals: Vec<_> = report
        .indeterminate
        .iter()
        .filter(|item| item.rule == RULE)
        .collect();
    assert_eq!(refusals.len(), 1, "refusal noise was emitted per client");
    assert!(matches!(
        &refusals[0].subject,
        Some(Subject::Site { scope }) if scope == "roaming"
    ));
    assert!(
        refusals[0].reason.contains("2 client(s) had zero usable")
            && refusals[0]
                .reason
                .contains("1 client(s) had exactly one AP observer"),
        "reason classes collapsed: {}",
        refusals[0].reason
    );
    assert!(report.rules_evaluated.contains(RULE));
}

#[test]
fn ap_signal_absences_stay_distinguishable_and_never_become_zero() {
    let absent = Map::new();
    let absent_series = one_series(&absent, CLIENT, &AP_SIGNAL_SPEC);
    assert!(
        absent_series
            .notes
            .iter()
            .any(|note| note.contains("no stat_sta surface")),
        "{:?}",
        absent_series.notes
    );

    let empty = stations(vec![]);
    let empty_series = one_series(&empty, CLIENT, &AP_SIGNAL_SPEC);
    assert!(
        empty_series
            .notes
            .iter()
            .any(|note| note.contains("ZERO rows")),
        "{:?}",
        empty_series.notes
    );

    let no_signal = stations(vec![station(CLIENT, Some(AP_A), None, None)]);
    let no_signal_series = one_series(&no_signal, CLIENT, &AP_SIGNAL_SPEC);
    assert_eq!(no_signal_series.points[0].value, None);
    assert!(
        no_signal_series
            .notes
            .iter()
            .any(|note| note.contains("no `signal`"))
    );

    let no_observer = stations(vec![station(CLIENT, None, Some(-80.0), None)]);
    let no_observer_series = one_series(&no_observer, CLIENT, &AP_SIGNAL_SPEC);
    assert_eq!(no_observer_series.points[0].value, Some(-80.0));
    assert_eq!(no_observer_series.points[0].observer, None);
    assert!(
        no_observer_series
            .notes
            .iter()
            .any(|note| note.contains("no `ap_mac` observer")),
        "{:?}",
        no_observer_series.notes
    );
    let blank_observer = stations(vec![station(CLIENT, Some(" \t"), Some(-80.0), None)]);
    assert_eq!(
        one_series(&blank_observer, CLIENT, &AP_SIGNAL_SPEC).points[0].observer,
        None
    );

    let no_clock = stations(vec![station(CLIENT, Some(AP_A), Some(-80.0), None)]);
    let no_clock_input = [SeriesInput {
        frame: None,
        stamp: "clockless",
        integrity_hash: Some("hash"),
        collected_at_ms: None,
        responses: &no_clock,
        fetches: &[],
    }];
    let no_clock_series = build_from(&no_clock_input, CLIENT, &AP_SIGNAL_SPEC);
    assert!(no_clock_series.points.is_empty());
    assert!(
        no_clock_series
            .notes
            .iter()
            .any(|note| note.contains("snapshot collection clock")),
        "{:?}",
        no_clock_series.notes
    );
    let no_clock_report =
        uniscope::check::run_rules_over_log(&no_clock_input, &Ruleset::embedded().unwrap());
    let no_clock_reason = refusal_reason(&no_clock_report);
    assert!(
        no_clock_reason.contains("0 readable clocked snapshot(s)")
            && no_clock_reason.contains("1 additional readable snapshot(s) had no body clock"),
        "clockless input contaminated the rule corpus: {no_clock_reason}"
    );

    let malformed = Map::from_iter([("stat_sta".to_string(), json!({"data": {}}))]);
    let unidentified = stations(vec![station("", Some(AP_A), Some(-80.0), None)]);
    let mixed = vec![Map::new(), stations(vec![]), malformed, unidentified];
    let mixed_report = run(&mixed, &Ruleset::embedded().unwrap());
    let mixed_reason = refusal_reason(&mixed_report);
    for expected in [
        "1 had no stat/sta surface or failure record",
        "1 returned an observed empty row set",
        "1 carried a malformed stat/sta body",
        "1 carried non-empty rows without a non-blank client identity",
    ] {
        assert!(
            mixed_reason.contains(expected),
            "absence class {expected:?} missing: {mixed_reason}"
        );
    }

    let failed_responses = Map::new();
    let failed_fetches = [FetchRecord {
        endpoint: "stat_sta".to_string(),
        method: "GET".to_string(),
        path: "api/s/default/stat/sta".to_string(),
        outcome: FetchOutcome::Failed {
            error: "negative control".to_string(),
        },
        latency_ms: None,
        fetched_at_ms: Some(HOUR_MS),
    }];
    let failed_input = [SeriesInput {
        frame: None,
        stamp: "failed",
        integrity_hash: Some("hash-failed"),
        collected_at_ms: Some(HOUR_MS),
        responses: &failed_responses,
        fetches: &failed_fetches,
    }];
    let failed_report =
        uniscope::check::run_rules_over_log(&failed_input, &Ruleset::embedded().unwrap());
    assert!(
        refusal_reason(&failed_report).contains("1 had a failed stat/sta fetch"),
        "fetch failure collapsed into absence: {}",
        refusal_reason(&failed_report)
    );

    let blank = vec![
        stations(vec![station("", Some(AP_A), Some(-80.0), None)]),
        stations(vec![station("", Some(AP_B), Some(-70.0), None)]),
    ];
    let blank_report = run(&blank, &Ruleset::embedded().unwrap());
    assert!(!blank_report.findings.iter().any(|item| item.rule == RULE));
    assert!(refusal_reason(&blank_report).contains("non-blank client identity"));
}

#[test]
fn healthy_rate_and_roam_events_cannot_upgrade_or_suppress_the_candidate() {
    let without_event = vec![
        stations(vec![healthy(AP_A, -82.0)]),
        stations(vec![healthy(AP_A, -78.0)]),
        stations(vec![healthy(AP_B, -72.0)]),
        stations(vec![healthy(AP_B, -68.0)]),
    ];
    let mut with_event = without_event.clone();
    with_event[3].insert(
        "system_log_all".to_string(),
        json!({"data": [{"key": "CLIENT_ROAMED_2", "previous_signal": -80, "signal": -70}]}),
    );
    let rs = Ruleset::embedded().unwrap();
    let a = run(&without_event, &rs);
    let b = run(&with_event, &rs);
    let first = finding(&a, CLIENT).expect("historical AP-side gap should be a candidate");
    let second = finding(&b, CLIENT).expect("event presence must not suppress the candidate");
    assert_eq!(
        serde_json::to_value(first).unwrap(),
        serde_json::to_value(second).unwrap(),
        "event testimony changed the candidate"
    );
    assert_eq!(first.severity, Severity::Info);
    assert_eq!(first.confidence, Confidence::Low);

    let all = format!(
        "{} {:?} {}",
        first.summary,
        first.evidence(),
        first.falsifier
    );
    for required in [
        "median -80.0 dBm",
        "median -70.0 dBm",
        "different times",
        "walked",
        "receive-chain differences",
        "does not establish simultaneous",
        "does not establish user impact",
        "not a sticky-client verdict",
        "marked location",
        "stationary",
        "client-side downlink",
    ] {
        assert!(all.contains(required), "missing {required:?}: {all}");
    }
    for span in [
        "1970-01-01T01:00:00Z .. 1970-01-01T02:00:00Z",
        "1970-01-01T03:00:00Z .. 1970-01-01T04:00:00Z",
    ] {
        assert!(all.contains(span), "observation span absent: {all}");
    }
    for forbidden in ["recommend moving", "recommended AP", "preferred AP"] {
        assert!(
            !all.contains(forbidden),
            "invented recommendation {forbidden:?}: {all}"
        );
    }
}

#[test]
fn rule_and_metric_are_registered_once() {
    let metrics = uniscope::series::metrics();
    assert_eq!(
        metrics
            .iter()
            .filter(|metric| **metric == METRIC_CLIENT_AP_SIGNAL)
            .count(),
        1
    );
    let rules = uniscope::check::rule_catalog();
    assert_eq!(rules.iter().filter(|rule| rule.id == RULE).count(), 1);
}
