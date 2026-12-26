//! Settling recorded predictions.
//!
//! The arithmetic is easy; the window is not. These tests exist mostly to pin
//! the anti-retrofit boundary, the same property attribution needs.

use serde_json::{Map, Value, json};
use uniscope::attribute::{Coverage, Expectation, Prediction};
use uniscope::grade::{ClaimVerification, Verdict, grade_one, verify_claims};
use uniscope::log::{ControllerInfo, FetchOutcome, FetchRecord, Snapshot, SnapshotStore};
use uniscope::ruleset::Ruleset;
use uniscope::series::SeriesInput;

mod common;

const HR: u64 = 3_600_000;
const AP: &str = "02:00:00:00:01:e8";

/// One snapshot carrying one hourly bucket at `at`, with the given retry share.
fn snap(at: u64, pct: f64) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert(
        "report_hourly_ap".to_string(),
        json!({"data": [{"ap": AP, "time": at, "wifi_tx_attempts": 1000.0,
                         "tx_retries": 1000.0 * pct / 100.0}]}),
    );
    m
}

/// Contiguous hourly buckets over `hours`, all at the same value, each in its
/// own snapshot collected long afterwards so every bucket reads as settled.
///
/// A series needs at least two buckets before it can derive a width from
/// spacing, and without a width no point can be judged settled — so a
/// one-bucket fixture is thinner than any real series and its points are
/// correctly dropped as unknowable.
fn run(hours: std::ops::RangeInclusive<u64>, pct: f64) -> Vec<(u64, Map<String, Value>)> {
    hours.map(|h| (400 * HR, snap(h * HR, pct))).collect()
}

fn predict(
    recorded_at_ms: u64,
    by: u64,
    below: Option<f64>,
    above: Option<f64>,
    min: usize,
) -> Prediction {
    Prediction {
        id: "pred-t".to_string(),
        recorded_at_ms,
        claim_valid_ms: Some(by),
        covers: vec![],
        hypothesis: Some("h".to_string()),
        expects: Some(Expectation {
            metric: "ap.tx_retry_pct".to_string(),
            subject: AP.to_string(),
            stat: "median".to_string(),
            below,
            above,
            min_samples: min,
            deadline_ms: recorded_at_ms + by,
            baseline: None,
        }),
        control_of: None,
    }
}

fn inputs<'a>(rows: &'a [(u64, Map<String, Value>)]) -> Vec<SeriesInput<'a>> {
    rows.iter()
        .map(|(clock, r)| SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(*clock),
            responses: r,
            fetches: &[],
        })
        .collect()
}

/// THE CRUX. Evidence recorded BEFORE the claim must not settle it — grading
/// over the window that produced the hypothesis is fitting a story to the
/// outcome, which is the whole thing the ledger exists to prevent.
///
/// Strictly greater, not `>=`: for a vendor-bucketed metric `at_ms` is the
/// bucket START, so a bucket that opened before the claim describes pre-claim
/// time even if it closed after.
#[test]
fn only_evidence_after_the_claim_can_settle_it() {
    let claim_at = 100 * HR;
    // Buckets: three BEFORE the claim at 5%, three AFTER at 40%.
    let rows: Vec<(u64, Map<String, Value>)> = [
        (97, 5.0),
        (98, 5.0),
        (99, 5.0),
        (101, 40.0),
        (102, 40.0),
        (103, 40.0),
    ]
    .iter()
    .map(|(h, pct)| (200 * HR, snap(h * HR, *pct)))
    .collect();
    let log = inputs(&rows);

    // "below 20" is TRUE of the pre-claim evidence and FALSE of the post-claim
    // evidence. If the window leaked backwards this would be confirmed.
    let g = grade_one(
        &predict(claim_at, 12 * HR, Some(20.0), None, 3),
        &log,
        300 * HR,
    );
    assert_eq!(
        g.verdict,
        Verdict::Refuted,
        "the grader used evidence from before the claim: {}",
        g.detail
    );
    assert_eq!(g.samples, 3, "pre-claim buckets were counted");

    // CONTROL: the same prediction against a bound the post-claim evidence
    // satisfies must confirm — otherwise the assertion above could be the
    // grader refusing everything.
    let ok = grade_one(
        &predict(claim_at, 12 * HR, Some(50.0), None, 3),
        &log,
        300 * HR,
    );
    assert_eq!(ok.verdict, Verdict::Confirmed, "{}", ok.detail);

    // A bucket that OPENED exactly at the claim instant is pre-claim: it
    // describes the hour leading up to the record.
    let boundary: Vec<(u64, Map<String, Value>)> = vec![
        (200 * HR, snap(claim_at, 5.0)),
        (200 * HR, snap(101 * HR, 40.0)),
    ];
    let b = grade_one(
        &predict(claim_at, 12 * HR, Some(20.0), None, 1),
        &inputs(&boundary),
        300 * HR,
    );
    assert_eq!(b.samples, 1, "the bucket starting AT the claim was counted");
}

/// Evidence after the DEADLINE must not settle it either. A prediction is a
/// claim about a period, not about whenever the number eventually cooperates.
#[test]
fn evidence_after_the_deadline_does_not_count() {
    let claim_at = 100 * HR;
    let rows: Vec<(u64, Map<String, Value>)> = [(101, 40.0), (102, 40.0), (150, 1.0), (151, 1.0)]
        .iter()
        .map(|(h, pct)| (200 * HR, snap(h * HR, *pct)))
        .collect();
    // Deadline at +5h: the two 1% buckets at +50h are outside it.
    let g = grade_one(
        &predict(claim_at, 5 * HR, Some(20.0), None, 2),
        &inputs(&rows),
        300 * HR,
    );
    assert_eq!(g.verdict, Verdict::Refuted, "{}", g.detail);
    assert_eq!(
        g.samples, 2,
        "post-deadline buckets were counted: {}",
        g.detail
    );
}

/// PENDING is not INDETERMINATE. A prediction that is not yet due has not
/// failed to be measured; it has not been measured yet, and those send a reader
/// to different places.
#[test]
fn pending_is_distinct_from_indeterminate() {
    let claim_at = 100 * HR;
    let rows = run(101..=104, 40.0);
    let log = inputs(&rows);

    // Log clock BEFORE the deadline.
    let p = grade_one(
        &predict(claim_at, 50 * HR, Some(20.0), None, 1),
        &log,
        120 * HR,
    );
    assert_eq!(p.verdict, Verdict::Pending);
    assert!(p.detail.contains("due"), "{}", p.detail);
    assert_eq!(p.samples, 0, "a pending record reported samples");
    assert!(p.corpus.is_empty());

    // Same record, deadline passed, but not enough samples.
    let i = grade_one(
        &predict(claim_at, 50 * HR, Some(20.0), None, 9),
        &log,
        300 * HR,
    );
    assert_eq!(i.verdict, Verdict::Indeterminate);
    assert!(i.detail.contains("too few"), "{}", i.detail);
    // Four settled buckets share the same synthetic snapshot stamp. Falling
    // short of nine prevents a verdict but does not erase the evidence.
    assert_eq!(i.samples, 4);
    assert_eq!(i.corpus, ["s"]);
    assert!(
        i.detail
            .contains("not the same as the prediction being wrong"),
        "an unsettleable prediction must not read as a failed one: {}",
        i.detail
    );
}

/// Due is judged against the LOG's clock, never the wall clock — so the same
/// log grades the same way on any day, which is the only reason a verdict is
/// worth recording.
#[test]
fn the_deadline_is_judged_against_the_logs_clock() {
    let claim_at = 100 * HR;
    let rows = run(101..=104, 40.0);
    let pred = predict(claim_at, 50 * HR, Some(20.0), None, 1);
    // The only thing that differs between these two calls is the log clock.
    assert_eq!(
        grade_one(&pred, &inputs(&rows), 149 * HR).verdict,
        Verdict::Pending
    );
    assert_eq!(
        grade_one(&pred, &inputs(&rows), 151 * HR).verdict,
        Verdict::Refuted
    );
}

/// A record with no bound could never be confirmed or refuted. `predict`
/// refuses to write one, but a hand-edited ledger can contain one, and it must
/// not be scored as though it held.
#[test]
fn an_unfalsifiable_record_is_never_confirmed() {
    let rows = run(101..=104, 40.0);
    let g = grade_one(
        &predict(100 * HR, 50 * HR, None, None, 1),
        &inputs(&rows),
        300 * HR,
    );
    assert_eq!(g.verdict, Verdict::Indeterminate);
    assert!(g.detail.contains("no bound"), "{}", g.detail);

    // A record with no expectation at all is a claim of authorship, not a
    // prediction, and says so rather than being silently skipped.
    let mut authorship = predict(100 * HR, 50 * HR, Some(1.0), None, 1);
    authorship.expects = None;
    let a = grade_one(&authorship, &inputs(&rows), 300 * HR);
    assert_eq!(a.verdict, Verdict::Indeterminate);
    assert!(a.detail.contains("authorship"), "{}", a.detail);
    // It has no deadline. Absent stays absent, in the type and on the wire:
    // a zero would read as a deadline of 1970-01-01.
    assert_eq!(a.deadline_ms, None);
    assert!(serde_json::to_value(&a).unwrap()["deadline_ms"].is_null());
    // Control: a record with an expectation carries its deadline.
    assert_eq!(g.deadline_ms, Some(150 * HR));
}

/// The range shape matters in practice: `below` AND `above` together express
/// "this should NOT move", a discriminator rather than a success criterion.
#[test]
fn a_two_sided_range_settles_on_both_edges() {
    let claim_at = 100 * HR;
    let at = |pct: f64| {
        let rows: Vec<(u64, Map<String, Value>)> =
            (101..=103).map(|h| (200 * HR, snap(h * HR, pct))).collect();
        grade_one(
            &predict(claim_at, 50 * HR, Some(32.0), Some(15.0), 3),
            &inputs(&rows),
            300 * HR,
        )
        .verdict
    };
    assert_eq!(at(22.0), Verdict::Confirmed, "inside the range");
    assert_eq!(at(40.0), Verdict::Refuted, "above the upper edge");
    assert_eq!(at(5.0), Verdict::Refuted, "below the lower edge");
}

/// A verdict that cannot be re-derived is an assertion with a scoreboard on
/// it. `predict` prints the whole falsifiable spec on the way IN, so `grade`
/// must return it on the way OUT: otherwise the graded metric, subject and
/// bound are unrecoverable from the ledger, including which of two
/// identically named APs a verdict concerns.
#[test]
fn a_verdict_carries_the_spec_it_was_graded_against() {
    let rows = run(101..=104, 40.0);
    let mut p = predict(100 * HR, 50 * HR, Some(20.0), None, 2);
    p.covers = vec![uniscope::attribute::Coverage {
        surface: "stat_device".to_string(),
        path: "radio_table[wifi0].channel".to_string(),
        entity: Some("ap1".to_string()),
    }];
    let g = grade_one(&p, &inputs(&rows), 300 * HR);

    let e = g
        .expects
        .as_ref()
        .expect("the graded expectation must survive the read-back");
    // Everything needed to re-derive the verdict without being there.
    assert_eq!(e.metric, "ap.tx_retry_pct");
    assert_eq!(e.subject, AP);
    assert_eq!(e.stat, "median");
    assert_eq!(e.below, Some(20.0));
    assert_eq!(e.min_samples, 2);
    // And the claim, so a reader can check whether the intervention this
    // verdict grades ever actually appeared in `diff`. A refutation whose claim
    // never attributed is a refutation of an experiment that may not have run.
    assert_eq!(g.covers.len(), 1);
    assert_eq!(g.covers[0].path, "radio_table[wifi0].channel");

    // It must survive JSON too — the machine path is the one a fleet audits.
    let json = serde_json::to_value(&g).expect("serialises");
    for key in ["metric", "subject", "stat", "below", "min_samples"] {
        assert!(
            json["expects"].get(key).is_some(),
            "expects.{key} missing from the JSON read-back: {json}"
        );
    }
    assert!(json["covers"][0]["path"].is_string());
}

#[test]
fn unsupported_stat_and_non_finite_or_crossed_bounds_are_indeterminate() {
    let rows = run(101..=104, 10.0);
    let log = inputs(&rows);

    // Unsupported stat must NOT silently grade `m.median` under the requested name.
    let mut bad_stat = predict(100 * HR, 50 * HR, Some(20.0), None, 2);
    bad_stat.expects.as_mut().unwrap().stat = "p95".to_string();
    let g_stat = grade_one(&bad_stat, &log, 300 * HR);
    assert_eq!(g_stat.verdict, Verdict::Indeterminate);
    assert!(g_stat.detail.contains("not supported"), "{}", g_stat.detail);

    // Non-finite bound in a hand-edited ledger must be Indeterminate, not Refuted.
    let g_nan = grade_one(
        &predict(100 * HR, 50 * HR, Some(f64::NAN), None, 2),
        &log,
        300 * HR,
    );
    assert_eq!(g_nan.verdict, Verdict::Indeterminate);
    assert!(g_nan.detail.contains("non-finite"), "{}", g_nan.detail);

    // Crossed bounds (above >= below) — BOTH strictly greater AND equal — must
    // be Indeterminate, not Refuted.
    let g_crossed = grade_one(
        &predict(100 * HR, 50 * HR, Some(10.0), Some(20.0), 2),
        &log,
        300 * HR,
    );
    assert_eq!(g_crossed.verdict, Verdict::Indeterminate);
    assert!(g_crossed.detail.contains("crossed"), "{}", g_crossed.detail);

    let g_equal = grade_one(
        &predict(100 * HR, 50 * HR, Some(10.0), Some(10.0), 2),
        &log,
        300 * HR,
    );
    assert_eq!(g_equal.verdict, Verdict::Indeterminate);
    assert!(g_equal.detail.contains("crossed"), "{}", g_equal.detail);
}

fn append_snap(
    store: &SnapshotStore,
    at_ms: u64,
    channel: u64,
    buckets: Vec<Value>,
    ruleset: &Ruleset,
) {
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": AP, "name": "AP IW",
             "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": channel}]},
            {"mac": "02:00:00:00:02:e9", "name": "AP IW",
             "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": 1}]}
        ]}),
    );
    responses.insert("report_hourly_ap".to_string(), json!({"data": buckets}));
    let fetches = vec![
        FetchRecord {
            endpoint: "stat_device".into(),
            method: "GET".into(),
            path: "api/s/default/stat/device".into(),
            outcome: FetchOutcome::Ok {
                envelope: "v1_meta_data".into(),
                rows: Some(2),
            },
            latency_ms: Some(1),
            fetched_at_ms: Some(at_ms),
        },
        FetchRecord {
            endpoint: "report_hourly_ap".into(),
            method: "POST".into(),
            path: "api/s/default/stat/report/hourly.ap".into(),
            outcome: FetchOutcome::Ok {
                envelope: "v1_meta_data".into(),
                rows: Some(1),
            },
            latency_ms: Some(1),
            fetched_at_ms: Some(at_ms),
        },
    ];
    let mut s = Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".into(),
        controller: ControllerInfo {
            base_url: "https://test".into(),
            site_internal_name: "default".into(),
            version: None,
        },
        collected_at_ms: Some(at_ms),
        duration_ms: 1,
        drift_hash: String::new(),
        drift_basis: vec![],
        withheld: std::collections::BTreeMap::new(),
        fetches,
        responses,
    };
    s.drift_hash =
        uniscope::log::drift_hash(&uniscope::log::config_projection(&s.responses, ruleset));
    store.append(&s, ruleset).unwrap();
}

#[test]
fn grade_cli_empty_ledger_emits_valid_json_and_unknown_id_refuses() {
    let root = common::unique_scratch("grade-cli-empty");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let ruleset = Ruleset::embedded().unwrap();
    append_snap(
        &store,
        1_787_968_800_000,
        11,
        vec![
            json!({"ap": AP, "time": 1_787_965_200_000u64, "wifi_tx_attempts": 1000.0, "tx_retries": 100.0}),
        ],
        &ruleset,
    );

    // Empty ledger + --json MUST produce valid JSON (not plain text).
    let out = common::uniscope()
        .args(["grade", "--json", "--data-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let body: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "empty grade --json was not JSON: {e}: {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(body["ledger_size"], 0);
    assert_eq!(body["shown"].as_array().unwrap().len(), 0);

    // Unknown --id MUST refuse with exit 2 (Rule 2a).
    let bad = common::uniscope()
        .args([
            "grade",
            "--id",
            "pred-does-not-exist",
            "--data-dir",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad.stderr).contains("REFUSED"),
        "{}",
        String::from_utf8_lossy(&bad.stderr)
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn predict_write_diff_attribute_and_grade_end_to_end_cli_loop() {
    let root = common::unique_scratch("e2e-predict-diff-grade");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let ruleset = Ruleset::embedded().unwrap();
    let t0 = 1_787_900_000_000u64;
    // Align bucket starts cleanly on hours.
    let h0 = (t0 / HR) * HR;
    append_snap(
        &store,
        h0 + 30 * 60_000,
        11,
        vec![
            json!({"ap": AP, "time": h0 - 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 250.0}),
            json!({"ap": AP, "time": h0 - HR, "wifi_tx_attempts": 1000.0, "tx_retries": 250.0}),
            // A second AP seen ONLY in this older snapshot (verifies predict checks full log).
            json!({"ap": "aa:bb:cc:dd:ee:77", "time": h0 - HR, "wifi_tx_attempts": 1000.0, "tx_retries": 50.0}),
        ],
        &ruleset,
    );

    // Write a REAL prediction (no --dry-run) scoped by MAC (--claim-entity AP).
    let pred_out = common::uniscope()
        .args([
            "predict",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "pinning first AP IW from 11 to 6 drops median retries below 15%",
            "--claim-surface",
            "stat_device",
            "--claim-path",
            "radio_table[wifi0].channel",
            "--claim-entity",
            AP,
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            AP,
            "--expect-stat",
            "median",
            "--expect-below",
            "15",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pred_out.status.code(),
        Some(0),
        "predict write failed: {}",
        String::from_utf8_lossy(&pred_out.stderr)
    );
    let pred_json: Value = serde_json::from_slice(&pred_out.stdout).unwrap();
    let pred_id = pred_json["id"].as_str().unwrap().to_string();

    // Right after the change (within the 6h claim window): channel moved 11 -> 6.
    append_snap(
        &store,
        h0 + HR,
        6,
        vec![
            json!({"ap": AP, "time": h0 - HR, "wifi_tx_attempts": 1000.0, "tx_retries": 250.0}),
            json!({"ap": AP, "time": h0, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0}),
        ],
        &ruleset,
    );

    // `diff` must attribute the MAC-scoped claim!
    let diff_out = common::uniscope()
        .args(["diff", "--json", "--data-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(diff_out.status.code(), Some(1));
    let diff_json: Value = serde_json::from_slice(&diff_out.stdout).unwrap();
    let changes = diff_json["changes"].as_array().unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0]["attribution"]["kind"], "attributed");
    assert_eq!(changes[0]["attribution"]["prediction_id"], pred_id);

    // After the 6h deadline: settled post-claim buckets show 8% retries (confirmed!).
    append_snap(
        &store,
        h0 + 10 * HR,
        6,
        vec![
            json!({"ap": AP, "time": h0 + 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 80.0}),
            json!({"ap": AP, "time": h0 + 3 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 80.0}),
            json!({"ap": AP, "time": h0 + 4 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 80.0}),
        ],
        &ruleset,
    );

    // `grade --id <pred_id> --json` must settle as confirmed.
    let grade_out = common::uniscope()
        .args([
            "grade",
            "--json",
            "--id",
            &pred_id,
            "--data-dir",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(grade_out.status.code(), Some(0));
    let grade_json: Value = serde_json::from_slice(&grade_out.stdout).unwrap();
    assert_eq!(grade_json["shown"][0]["verdict"], "confirmed");
    assert_eq!(grade_json["tally_lifetime"]["confirmed"], 1);

    // Unknown --id against a non-empty ledger still refuses exit 2.
    let missing = common::uniscope()
        .args([
            "grade",
            "--id",
            "pred-not-real",
            "--data-dir",
            root.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(2));

    // Subject seen only in an earlier snapshot MUST still be accepted by predict
    // (whole-log validation matching `series` and `grade`).
    let historical_sub = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "historical subject",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            "aa:bb:cc:dd:ee:77",
            "--expect-stat",
            "median",
            "--expect-below",
            "15",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(
        historical_sub.status.code(),
        Some(0),
        "predict rejected subject present in earlier snapshot: {}",
        String::from_utf8_lossy(&historical_sub.stderr)
    );

    // A corrupt snapshot must be surfaced in `grade --json` (`unreadable_snapshots`)
    // and refused by `predict` rather than silently back-dating against an older one.
    let corrupt_path = root
        .join("sites/default/snapshots")
        .join("2026-09-09T00-00-00Z-abcdef012345.json.zst");
    std::fs::write(&corrupt_path, b"not valid zstd").unwrap();

    let grade_corrupt = common::uniscope()
        .args(["grade", "--json", "--data-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(grade_corrupt.status.code(), Some(0));
    let grade_corrupt_json: Value = serde_json::from_slice(&grade_corrupt.stdout).unwrap();
    let unreadable = grade_corrupt_json["unreadable_snapshots"]
        .as_array()
        .unwrap();
    assert_eq!(
        unreadable.len(),
        1,
        "corrupt snapshot was silently dropped by grade: {grade_corrupt_json}"
    );

    let pred_corrupt = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "should refuse on corrupt log",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            AP,
            "--expect-stat",
            "median",
            "--expect-below",
            "15",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(
        pred_corrupt.status.code(),
        Some(2),
        "predict silently back-dated past a corrupt snapshot"
    );
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn multi_stat_grading_evaluates_p90_p10_min_max_accurately() {
    let claim_at = 100 * HR;
    // Five distinct post-claim values so all five statistics disagree:
    //   min = 10.0, p10 = 14.0, median = 30.0, p90 = 70.0, max = 90.0
    let rows: Vec<(u64, Map<String, Value>)> = [
        (101, 10.0),
        (102, 20.0),
        (103, 30.0),
        (104, 40.0),
        (105, 90.0),
    ]
    .iter()
    .map(|(h, pct)| (300 * HR, snap(h * HR, *pct)))
    .collect();
    let log = inputs(&rows);

    let cases = [
        ("min", 10.0),
        ("p10", 14.0),
        ("median", 30.0),
        ("p90", 70.0),
        ("max", 90.0),
    ];
    for (stat, expected) in cases {
        let mut p = predict(
            claim_at,
            20 * HR,
            Some(expected + 0.5),
            Some(expected - 0.5),
            5,
        );
        p.expects.as_mut().unwrap().stat = stat.to_string();
        let g = grade_one(&p, &log, 300 * HR);
        assert_eq!(
            g.verdict,
            Verdict::Confirmed,
            "stat {stat} expected {expected}, got: {}",
            g.detail
        );
        // Every other stat must REFUTE against this tight band.
        for (other, _) in cases {
            if other == stat {
                continue;
            }
            let mut q = p.clone();
            q.expects.as_mut().unwrap().stat = other.to_string();
            let gq = grade_one(&q, &log, 300 * HR);
            assert_eq!(
                gq.verdict,
                Verdict::Refuted,
                "stat {other} unexpectedly confirmed inside {stat}'s band ({expected}): {}",
                gq.detail
            );
        }
    }

    // Even-n interpolation check: [10, 20, 30, 50] -> p10=13.0, median=25.0, p90=44.0.
    let even_rows: Vec<(u64, Map<String, Value>)> =
        [(101, 10.0), (102, 20.0), (103, 30.0), (104, 50.0)]
            .iter()
            .map(|(h, pct)| (300 * HR, snap(h * HR, *pct)))
            .collect();
    let even_log = inputs(&even_rows);
    for (stat, expected) in [("p10", 13.0), ("median", 25.0), ("p90", 44.0)] {
        let mut p = predict(
            claim_at,
            20 * HR,
            Some(expected + 0.2),
            Some(expected - 0.2),
            4,
        );
        p.expects.as_mut().unwrap().stat = stat.to_string();
        let g = grade_one(&p, &even_log, 300 * HR);
        assert_eq!(
            g.verdict,
            Verdict::Confirmed,
            "even-n {stat} expected {expected}: {}",
            g.detail
        );
    }
}

#[test]
fn verify_claims_separates_observed_from_not_observed_without_mutating_verdict() {
    let ruleset = Ruleset::embedded().unwrap();
    let ap2 = "02:00:00:00:02:e9";

    let make_snap = |at_ms: u64, ch1: u64, ch2: u64| -> (u64, Snapshot) {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"data": [
                {"mac": AP, "name": "AP IW",
                 "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": ch1}]},
                {"mac": ap2, "name": "AP IW",
                 "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": ch2}]}
            ]}),
        );
        (
            at_ms,
            Snapshot {
                schema: uniscope::log::SCHEMA,
                collector: "test".into(),
                controller: ControllerInfo {
                    base_url: "https://test".into(),
                    site_internal_name: "default".into(),
                    version: None,
                },
                collected_at_ms: Some(at_ms),
                duration_ms: 1,
                drift_hash: String::new(),
                drift_basis: vec![],
                withheld: std::collections::BTreeMap::new(),
                fetches: vec![],
                responses,
            },
        )
    };

    // AP changes 11 -> 6 between 100h and 102h; ap2 stays on 1 throughout.
    let clocked = vec![
        make_snap(100 * HR, 11, 1),
        make_snap(102 * HR, 6, 1),
        make_snap(120 * HR, 6, 1),
    ];
    let hist = uniscope::history::build(&clocked, &ruleset);

    let rows = run(101..=104, 40.0);
    let log = inputs(&rows);

    let mut p_observed = predict(100 * HR, 10 * HR, Some(50.0), None, 2);
    p_observed.id = "pred-obs".into();
    p_observed.covers = vec![Coverage {
        surface: "stat_device".into(),
        path: "radio_table[wifi0].channel".into(),
        entity: Some(AP.into()),
    }];

    let mut p_not_observed = predict(100 * HR, 10 * HR, Some(10.0), None, 2);
    p_not_observed.id = "pred-unrun".into();
    p_not_observed.covers = vec![Coverage {
        surface: "stat_device".into(),
        path: "radio_table[wifi0].channel".into(),
        entity: Some(ap2.into()),
    }];

    let mut p_control = predict(100 * HR, 10 * HR, Some(50.0), None, 2);
    p_control.id = "pred-ctrl".into();
    p_control.control_of = Some("pred-obs".into());

    let mut graded = vec![
        grade_one(&p_observed, &log, 120 * HR),
        grade_one(&p_not_observed, &log, 120 * HR),
        grade_one(&p_control, &log, 120 * HR),
    ];
    assert_eq!(graded[0].verdict, Verdict::Confirmed);
    assert_eq!(graded[1].verdict, Verdict::Refuted);
    assert_eq!(graded[2].verdict, Verdict::Confirmed);

    verify_claims(&mut graded, Some(&hist), clocked.len());

    // Verdicts MUST NOT be mutated by verify_claims.
    assert_eq!(graded[0].verdict, Verdict::Confirmed);
    assert_eq!(graded[1].verdict, Verdict::Refuted);
    assert_eq!(graded[2].verdict, Verdict::Confirmed);

    assert_eq!(
        graded[0].claim_verification,
        ClaimVerification::Observed {
            observed_paths: 1,
            total_paths: 1,
            transitions: 1,
            first_bracket_start_ms: 100 * HR,
            first_bracket_end_ms: 102 * HR,
        }
    );
    assert_eq!(
        graded[1].claim_verification,
        ClaimVerification::NotObserved {
            snapshots_checked: 3
        }
    );
    let tally = uniscope::grade::Tally::of(&graded);
    assert_eq!(tally.claim_not_observed, 1);
    assert!(
        tally.line().contains("(1 settled with claim NOT observed)"),
        "expected unexecuted-claim callout in tally line, got: {}",
        tally.line()
    );
    let clean_tally = uniscope::grade::Tally::of([&graded[0], &graded[2]]);
    assert_eq!(clean_tally.claim_not_observed, 0);
    assert!(
        !clean_tally.line().contains("claim NOT observed"),
        "clean tally must stay terse: {}",
        clean_tally.line()
    );
    assert_eq!(
        graded[2].claim_verification,
        ClaimVerification::NotApplicable
    );

    // Pre-claim (`after_ms < recorded_at_ms`) and post-deadline (`after_ms >= deadline_ms`)
    // transitions must NOT satisfy `Observed` — pins `verify_claims`'s window guard.
    let mut out_of_window = vec![
        // Recorded at 105*HR (after the 100..102*HR transition): pre-claim!
        {
            let mut p = predict(105 * HR, 10 * HR, Some(20.0), None, 1);
            p.id = "pred-after-change".to_string();
            p.covers = vec![uniscope::attribute::Coverage {
                surface: "stat_device".to_string(),
                path: "radio_table[wifi0].channel".to_string(),
                entity: Some(AP.to_string()),
            }];
            grade_one(&p, &log, 300 * HR)
        },
        // Recorded at 90*HR with deadline 100*HR (transition at 100*HR is at/after deadline):
        {
            let mut p = predict(90 * HR, 10 * HR, Some(20.0), None, 1);
            p.id = "pred-before-change".to_string();
            p.covers = vec![uniscope::attribute::Coverage {
                surface: "stat_device".to_string(),
                path: "radio_table[wifi0].channel".to_string(),
                entity: Some(AP.to_string()),
            }];
            grade_one(&p, &log, 300 * HR)
        },
    ];
    verify_claims(&mut out_of_window, Some(&hist), clocked.len());
    assert_eq!(
        out_of_window[0].claim_verification,
        ClaimVerification::NotObserved {
            snapshots_checked: 3
        },
        "pre-claim transition was falsely counted as Observed"
    );
    assert_eq!(
        out_of_window[1].claim_verification,
        ClaimVerification::NotObserved {
            snapshots_checked: 3
        },
        "post-deadline transition was falsely counted as Observed"
    );
}

#[test]
fn phase4a_baseline_control_of_and_claim_verification_cli_loop() {
    let root = common::unique_scratch("phase4a-cli-loop");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let ruleset = Ruleset::embedded().unwrap();
    let ap2 = "02:00:00:00:02:e9";
    let h0 = (1_787_900_000_000u64 / HR) * HR;

    // Seed 4 settled hourly buckets for AP: [10%, 20%, 30%, 50%] ->
    // min=10, q25=17.5, median=25, q75=35, max=50, iqr=17.5.
    append_snap(
        &store,
        h0 + 30 * 60_000,
        11,
        vec![
            json!({"ap": AP, "time": h0 - 4 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 100.0}),
            json!({"ap": AP, "time": h0 - 3 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0}),
            json!({"ap": AP, "time": h0 - 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 300.0}),
            json!({"ap": AP, "time": h0 - HR, "wifi_tx_attempts": 1000.0, "tx_retries": 500.0}),
            json!({"ap": ap2, "time": h0 - 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 150.0}),
            json!({"ap": ap2, "time": h0 - HR, "wifi_tx_attempts": 1000.0, "tx_retries": 250.0}),
        ],
        &ruleset,
    );

    // 1. Primary prediction with two-sided band [10, 45] (width 35.0 -> band/IQR = 2.0).
    let primary_out = common::uniscope()
        .args([
            "predict",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "moving AP to ch 6 keeps p90 retries between 10 and 45",
            "--claim-surface",
            "stat_device",
            "--claim-path",
            "radio_table[wifi0].channel",
            "--claim-entity",
            AP,
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            AP,
            "--expect-stat",
            "p90",
            "--expect-above",
            "10",
            "--expect-below",
            "45",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(
        primary_out.status.code(),
        Some(0),
        "primary predict failed: {}",
        String::from_utf8_lossy(&primary_out.stderr)
    );
    let primary_json: Value = serde_json::from_slice(&primary_out.stdout).unwrap();
    let primary_id = primary_json["id"].as_str().unwrap().to_string();
    let baseline = &primary_json["expects"]["baseline"];
    assert_eq!(baseline["samples"], 4);
    assert!((baseline["iqr"].as_f64().unwrap() - 17.5).abs() < 1e-9);
    assert!((baseline["band_to_iqr_ratio"].as_f64().unwrap() - 2.0).abs() < 1e-9);

    // 2. --control-of pointing at a nonexistent id MUST refuse with exit 2.
    let bad_ctrl = common::uniscope()
        .args([
            "predict",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "bad control link",
            "--control-of",
            "pred-missing",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            ap2,
            "--expect-stat",
            "median",
            "--expect-below",
            "30",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ctrl.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&bad_ctrl.stderr).contains("REFUSED"),
        "{}",
        String::from_utf8_lossy(&bad_ctrl.stderr)
    );

    // 3. Valid --control-of linking to primary_id succeeds.
    let ctrl_out = common::uniscope()
        .args([
            "predict",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "untouched AP stays below 30%",
            "--control-of",
            &primary_id,
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            ap2,
            "--expect-stat",
            "median",
            "--expect-below",
            "30",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(
        ctrl_out.status.code(),
        Some(0),
        "control predict failed: {}",
        String::from_utf8_lossy(&ctrl_out.stderr)
    );
    let ctrl_json: Value = serde_json::from_slice(&ctrl_out.stdout).unwrap();
    let ctrl_id = ctrl_json["id"].as_str().unwrap().to_string();
    assert_eq!(ctrl_json["control_of"], primary_id);

    // 4. Second claimed prediction on ap2 whose channel will NEVER move (and will refute).
    let unrun_out = common::uniscope()
        .args([
            "predict",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "moving ap2 drops retries below 5%",
            "--claim-surface",
            "stat_device",
            "--claim-path",
            "radio_table[wifi0].channel",
            "--claim-entity",
            ap2,
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            ap2,
            "--expect-stat",
            "median",
            "--expect-below",
            "5",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(unrun_out.status.code(), Some(0));
    let unrun_id = serde_json::from_slice::<Value>(&unrun_out.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Only AP moves 11 -> 6; ap2 stays on channel 1.
    append_snap(
        &store,
        h0 + HR,
        6,
        vec![json!({"ap": AP, "time": h0, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0})],
        &ruleset,
    );
    append_snap(
        &store,
        h0 + 10 * HR,
        6,
        vec![
            json!({"ap": AP, "time": h0 + 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 150.0}),
            json!({"ap": AP, "time": h0 + 3 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 250.0}),
            json!({"ap": ap2, "time": h0 + 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0}),
            json!({"ap": ap2, "time": h0 + 3 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0}),
        ],
        &ruleset,
    );

    let grade_out = common::uniscope()
        .args(["grade", "--json", "--data-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(grade_out.status.code(), Some(0));
    let grade_json: Value = serde_json::from_slice(&grade_out.stdout).unwrap();
    let shown = grade_json["shown"].as_array().unwrap();
    let find = |id: &str| shown.iter().find(|g| g["id"] == id).unwrap();

    let g_primary = find(&primary_id);
    assert_eq!(g_primary["verdict"], "confirmed");
    assert_eq!(g_primary["claim_verification"]["status"], "observed");
    assert_eq!(g_primary["claim_verification"]["transitions"], 1);
    assert_eq!(g_primary["expects"]["baseline"]["samples"], 4);

    let g_ctrl = find(&ctrl_id);
    assert_eq!(g_ctrl["verdict"], "confirmed");
    assert_eq!(g_ctrl["control_of"], primary_id);
    assert_eq!(g_ctrl["claim_verification"]["status"], "not_applicable");

    let g_unrun = find(&unrun_id);
    assert_eq!(g_unrun["verdict"], "refuted");
    assert_eq!(g_unrun["claim_verification"]["status"], "not_observed");
    assert_eq!(g_unrun["claim_verification"]["snapshots_checked"], 3);

    // Human output surfaces baseline, control_of, observed, and not_observed clearly.
    let human_out = common::uniscope()
        .args(["grade", "--data-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(human_out.status.code(), Some(0));
    let human = String::from_utf8_lossy(&human_out.stdout);
    assert!(human.contains("control of:"), "{human}");
    assert!(human.contains("baseline (4 settled):"), "{human}");
    assert!(human.contains("band/IQR 2.00x"), "{human}");
    assert!(human.contains("claim observed:"), "{human}");
    assert!(
        human.contains("claim NOT observed in history")
            && human.contains("experiment may not have run"),
        "{human}"
    );

    // Two otherwise-identical dry-run predictions differing ONLY in `--control-of`
    // must produce distinct content-addressed IDs.
    let base_dry = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "control id test",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            ap2,
            "--expect-stat",
            "median",
            "--expect-above",
            "10",
            "--expect-below",
            "30",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    let linked_dry = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "control id test",
            "--control-of",
            &primary_id,
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            ap2,
            "--expect-stat",
            "median",
            "--expect-above",
            "10",
            "--expect-below",
            "30",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    let linked_other_dry = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "control id test",
            "--control-of",
            &unrun_id,
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            ap2,
            "--expect-stat",
            "median",
            "--expect-above",
            "10",
            "--expect-below",
            "30",
            "--expect-min-samples",
            "2",
            "--by",
            "6h",
        ])
        .output()
        .unwrap();
    assert_eq!(base_dry.status.code(), Some(0));
    assert_eq!(linked_dry.status.code(), Some(0));
    assert_eq!(linked_other_dry.status.code(), Some(0));
    let base_id = serde_json::from_slice::<Value>(&base_dry.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let linked_id = serde_json::from_slice::<Value>(&linked_dry.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let linked_other_id = serde_json::from_slice::<Value>(&linked_other_dry.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(
        base_id, linked_id,
        "predictions differing only in --control-of presence collided on id"
    );
    assert_ne!(
        linked_id, linked_other_id,
        "predictions differing only in --control-of target id collided on id"
    );

    // Backward compatibility: a legacy ledger line lacking `baseline` and
    // `control_of` deserializes cleanly.
    let legacy_line = json!({
        "kind": "prediction",
        "id": "pred-legacy",
        "recorded_at_ms": 1_000,
        "claim_valid_ms": 3_600_000,
        "covers": [],
        "hypothesis": "old format",
        "expects": {
            "metric": "ap.tx_retry_pct",
            "subject": AP,
            "stat": "median",
            "below": 15.0,
            "above": null,
            "min_samples": 2,
            "deadline_ms": 3_601_000
        }
    });
    let legacy_path = root.join("legacy-ledger.jsonl");
    std::fs::write(&legacy_path, format!("{legacy_line}\n")).unwrap();
    let (legacy_preds, skipped) = uniscope::attribute::read_ledger(&legacy_path).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(legacy_preds.len(), 1);
    assert!(legacy_preds[0].control_of.is_none());
    assert!(legacy_preds[0].expects.as_ref().unwrap().baseline.is_none());

    std::fs::remove_dir_all(&root).ok();
}

/// Full-bucket upper-edge honesty for `VendorBucketed` metrics: a bucket's
/// `at_ms` is its START, so a bucket only fits inside the grading window when
/// `at_ms > recorded_at_ms` AND `at_ms + window_secs * 1000 <= deadline_ms`.
/// A bucket starting at `deadline_ms` (`[deadline, deadline + 1h]`) or
/// straddling `deadline_ms` (`[deadline - 30m, deadline + 30m]`) must NEVER
/// settle a prediction.
#[test]
fn vendor_bucket_starting_at_or_straddling_deadline_is_excluded() {
    // Part 1: exact hour-aligned deadline.
    // claim_at = 100h, deadline = 102h:
    //   [101h, 102h] = [deadline - 1h, deadline] -> INCLUDED (40%)
    //   [102h, 103h] = [deadline, deadline + 1h] -> EXCLUDED (1%)
    let claim_at = 100 * HR;
    let deadline_exact = 102 * HR;
    let rows_exact: Vec<(u64, Map<String, Value>)> = [
        (101 * HR, 40.0),      // [deadline - 1h, deadline] -> INCLUDED
        (deadline_exact, 1.0), // [deadline, deadline + 1h] -> EXCLUDED
        (103 * HR, 1.0),       // post-deadline -> EXCLUDED
    ]
    .iter()
    .map(|(t, pct)| (300 * HR, snap(*t, *pct)))
    .collect();
    let g_exact = grade_one(
        &predict(claim_at, 2 * HR, Some(20.0), None, 1),
        &inputs(&rows_exact),
        300 * HR,
    );
    assert_eq!(
        g_exact.verdict,
        Verdict::Refuted,
        "bucket starting AT deadline_ms leaked into verdict: {}",
        g_exact.detail
    );
    assert_eq!(
        g_exact.samples, 1,
        "expected only [deadline - 1h, deadline] to count, got {} sample(s): {}",
        g_exact.samples, g_exact.detail
    );

    // Part 2: mid-hour deadline so a bucket straddles deadline_ms.
    // claim_at = 100h, by = 2h30m -> deadline = 102h30m:
    //   [101h, 102h] closes before deadline -> INCLUDED (40%)
    //   [102h, 103h] = [deadline - 30m, deadline + 30m] -> EXCLUDED (1%)
    //   [103h, 104h] post-deadline -> EXCLUDED (1%)
    let half_hr = HR / 2;
    let rows_straddle: Vec<(u64, Map<String, Value>)> = [
        (101 * HR, 40.0), // [101h, 102h] <= 102h30m -> INCLUDED
        (102 * HR, 1.0),  // [deadline - 30m, deadline + 30m] -> EXCLUDED
        (103 * HR, 1.0),  // post-deadline -> EXCLUDED
    ]
    .iter()
    .map(|(t, pct)| (300 * HR, snap(*t, *pct)))
    .collect();
    let g_straddle = grade_one(
        &predict(claim_at, 2 * HR + half_hr, Some(20.0), None, 1),
        &inputs(&rows_straddle),
        300 * HR,
    );
    assert_eq!(
        g_straddle.verdict,
        Verdict::Refuted,
        "straddling bucket [deadline - 30m, deadline + 30m] leaked into verdict: {}",
        g_straddle.detail
    );
    assert_eq!(
        g_straddle.samples, 1,
        "expected only the fully-closed pre-deadline bucket to count, got {} sample(s): {}",
        g_straddle.samples, g_straddle.detail
    );

    // If min_samples = 2, excluding the straddling bucket must yield Indeterminate
    // rather than settling on the straddling bucket.
    let g_indet = grade_one(
        &predict(claim_at, 2 * HR + half_hr, Some(20.0), None, 2),
        &inputs(&rows_straddle),
        300 * HR,
    );
    assert_eq!(
        g_indet.verdict,
        Verdict::Indeterminate,
        "straddling bucket settled a prediction requiring 2 samples: {}",
        g_indet.detail
    );
}

#[test]
fn verify_claims_separates_full_observed_partial_and_deadline_straddling_brackets() {
    let ruleset = Ruleset::embedded().unwrap();
    let ap2 = "02:00:00:00:02:e9";

    let make_snap = |at_ms: u64, ch1: u64, ch2: u64| -> (u64, Snapshot) {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"data": [
                {"mac": AP, "name": "AP IW",
                 "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": ch1}]},
                {"mac": ap2, "name": "AP IW",
                 "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": ch2}]}
            ]}),
        );
        (
            at_ms,
            Snapshot {
                schema: uniscope::log::SCHEMA,
                collector: "test".into(),
                controller: ControllerInfo {
                    base_url: "https://test".into(),
                    site_internal_name: "default".into(),
                    version: None,
                },
                collected_at_ms: Some(at_ms),
                duration_ms: 1,
                drift_hash: String::new(),
                drift_basis: vec![],
                withheld: std::collections::BTreeMap::new(),
                fetches: vec![],
                responses,
            },
        )
    };

    // Timeline:
    //   100h: AP=11, ap2=1
    //   102h: AP=6,  ap2=1  (AP moved in [100h, 102h])
    //   108h: AP=6,  ap2=1  (still unchanged)
    //   115h: AP=6,  ap2=6  (ap2 moved in [108h, 115h], straddling deadline 110h!)
    let clocked = vec![
        make_snap(100 * HR, 11, 1),
        make_snap(102 * HR, 6, 1),
        make_snap(108 * HR, 6, 1),
        make_snap(115 * HR, 6, 6),
    ];
    let hist = uniscope::history::build(&clocked, &ruleset);

    let rows = run(101..=104, 40.0);
    let log = inputs(&rows);

    // 1. Two claimed paths where only 1 moves inside [100h, 106h] (deadline 106h,
    //    so ap2's [108h, 115h] transition is completely post-deadline):
    //    -> PartiallyObserved { observed_paths: 1, total_paths: 2, straddling_paths: 0 }
    let mut p_subset = predict(100 * HR, 6 * HR, Some(50.0), None, 2);
    p_subset.id = "pred-subset".into();
    p_subset.covers = vec![
        Coverage {
            surface: "stat_device".into(),
            path: "radio_table[wifi0].channel".into(),
            entity: Some(AP.into()),
        },
        Coverage {
            surface: "stat_device".into(),
            path: "radio_table[wifi0].channel".into(),
            entity: Some(ap2.into()),
        },
    ];

    // 2. One claimed path (ap2) whose bracket [108h, 115h] straddles deadline 110h:
    //    -> PartiallyObserved { observed_paths: 1, total_paths: 1, straddling_paths: 1 }
    let mut p_straddle = predict(100 * HR, 10 * HR, Some(50.0), None, 2);
    p_straddle.id = "pred-straddle".into();
    p_straddle.covers = vec![Coverage {
        surface: "stat_device".into(),
        path: "radio_table[wifi0].channel".into(),
        entity: Some(ap2.into()),
    }];

    // 3. Two claimed paths where BOTH close <= deadline 120h:
    //    -> Observed { observed_paths: 2, total_paths: 2, transitions: 2 }
    let mut p_full = predict(100 * HR, 20 * HR, Some(50.0), None, 2);
    p_full.id = "pred-full".into();
    p_full.covers = vec![
        Coverage {
            surface: "stat_device".into(),
            path: "radio_table[wifi0].channel".into(),
            entity: Some(AP.into()),
        },
        Coverage {
            surface: "stat_device".into(),
            path: "radio_table[wifi0].channel".into(),
            entity: Some(ap2.into()),
        },
    ];

    let mut graded = vec![
        grade_one(&p_subset, &log, 120 * HR),
        grade_one(&p_straddle, &log, 120 * HR),
        grade_one(&p_full, &log, 120 * HR),
    ];
    verify_claims(&mut graded, Some(&hist), clocked.len());

    // Verdicts stay untouched.
    assert_eq!(graded[0].verdict, Verdict::Confirmed);
    assert_eq!(graded[1].verdict, Verdict::Confirmed);
    assert_eq!(graded[2].verdict, Verdict::Confirmed);

    assert_eq!(
        graded[0].claim_verification,
        ClaimVerification::PartiallyObserved {
            observed_paths: 1,
            total_paths: 2,
            straddling_paths: 0,
            first_bracket_start_ms: 100 * HR,
            first_bracket_end_ms: 102 * HR,
        }
    );
    assert_eq!(
        graded[1].claim_verification,
        ClaimVerification::PartiallyObserved {
            observed_paths: 1,
            total_paths: 1,
            straddling_paths: 1,
            first_bracket_start_ms: 108 * HR,
            first_bracket_end_ms: 115 * HR,
        }
    );
    assert_eq!(
        graded[2].claim_verification,
        ClaimVerification::Observed {
            observed_paths: 2,
            total_paths: 2,
            transitions: 2,
            first_bracket_start_ms: 100 * HR,
            first_bracket_end_ms: 102 * HR,
        }
    );
}

#[test]
fn a_quantile_of_nothing_is_none_not_a_number() {
    use uniscope::grade::quantile;

    assert_eq!(quantile(&[], 0.5), None);
    for p in [-0.1, 1.1, 2.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(quantile(&[1.0, 2.0], p), None, "p = {p}");
    }
    // Controls: the same call shape answers when there is something to answer.
    assert_eq!(quantile(&[7.0], 0.9), Some(7.0));
    assert_eq!(quantile(&[1.0, 2.0, 3.0, 4.0], 0.0), Some(1.0));
    assert_eq!(quantile(&[1.0, 2.0, 3.0, 4.0], 0.5), Some(2.5));
    assert_eq!(quantile(&[1.0, 2.0, 3.0, 4.0], 1.0), Some(4.0));
    assert_eq!(quantile(&[10.0, 20.0, 30.0, 40.0, 50.0], 0.25), Some(20.0));
    assert_eq!(quantile(&[10.0, 20.0, 30.0, 40.0, 50.0], 0.75), Some(40.0));
}
