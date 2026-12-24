//! `series` over the vendor's hourly buckets.
//!
//! Payloads are SYNTHETIC but shaped from the live corpus (rule 8: labeled).
//! The numbers in the revision test are the real measured ones — the snapshot
//! taken at 14:24 reported the 14:00 hour with 11,951.69 attempts and a later
//! snapshot reported 28,784.19 — because that partial-then-settled behaviour is
//! the whole reason this module exists.

use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::log::{ControllerInfo, SCHEMA, Snapshot, SnapshotRef, drift_basis, drift_hash};
use uniscope::ruleset::Ruleset;
use uniscope::series::{METRIC_DEVICE_CPU, METRIC_RETRY_PCT, retry_pct, subjects};

mod common;

const AP: &str = "02:00:00:00:01:e8";

/// One snapshot carrying the given hourly rows, plus the ref that names it.
fn snap(stamp: &str, rows: Value) -> (SnapshotRef, Snapshot) {
    // Collected well after any bucket these tests use, so buckets read as
    // settled unless a test says otherwise via `snap_at`.
    snap_at(stamp, rows, Some(1_000 * H))
}

fn snap_at(stamp: &str, rows: Value, collected_at_ms: Option<u64>) -> (SnapshotRef, Snapshot) {
    let rs = Ruleset::embedded().unwrap();
    let mut responses = Map::new();
    responses.insert("report_hourly_ap".to_string(), json!({"data": rows}));
    let projection = uniscope::log::config_projection(&responses, &rs);
    (
        SnapshotRef {
            path: PathBuf::from(format!("{stamp}.json.zst")),
            stamp: stamp.to_string(),
            integrity_hash: "deadbeef".to_string(),
        },
        Snapshot {
            schema: SCHEMA,
            collector: "test".to_string(),
            controller: ControllerInfo {
                base_url: "https://192.0.2.1".to_string(),
                site_internal_name: "default".to_string(),
                version: None,
            },
            collected_at_ms,
            duration_ms: 1,
            drift_hash: drift_hash(&projection),
            drift_basis: drift_basis(&rs),
            fetches: vec![],
            responses,
        },
    )
}

fn bucket(at_ms: u64, retries: f64, attempts: f64) -> Value {
    json!({"ap": AP, "time": at_ms, "tx_retries": retries, "wifi_tx_attempts": attempts})
}

const H: u64 = 3_600_000;

fn build(pairs: Vec<(SnapshotRef, Snapshot)>) -> uniscope::series::Series {
    let (refs, snaps): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
    retry_pct(&refs, &snaps, AP)
}

fn run_series_cli(root: &std::path::Path, args: &[&str]) -> (i32, String, String) {
    let out = common::uniscope()
        .arg("series")
        .args(args)
        .arg("--data-dir")
        .arg(root)
        .output()
        .expect("binary runs");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

/// THE reason this module exists. Each `collect` fetches `[now-24h, now]`, so a
/// bucket appears in ~24 snapshots — and measured over 30 real snapshots, 100 of
/// 200 shared buckets CHANGED VALUE. The mechanism: an hour still in progress
/// accumulates, then settles. Taking the first sighting reports a 24-minute hour
/// as an hour.
#[test]
fn the_latest_sighting_of_a_bucket_wins_and_the_revision_is_declared() {
    // Real measured values from the live corpus.
    let series = build(vec![
        snap_at(
            "2026-08-29T14-24-49Z",
            json!([bucket(14 * H, 1986.75, 11951.694444444443)]),
            Some(14 * H + 24 * 60_000),
        ),
        snap_at(
            "2026-08-30T02-08-29Z",
            json!([bucket(14 * H, 4540.25, 28784.194444444445)]),
            Some(20 * H),
        ),
    ]);
    assert_eq!(series.points.len(), 1, "one bucket, not one per sighting");
    let p = &series.points[0];
    assert_eq!(
        p.denominator,
        Some(28784.194444444445),
        "the partial sighting won; a 24-minute hour would be reported as an hour"
    );
    assert_eq!(
        p.from_snapshot, "2026-08-30T02-08-29Z",
        "vantage must name the settled sighting"
    );
    assert!(
        p.revised,
        "the disagreement between sightings must not be hidden"
    );
    assert!(
        series.notes.iter().any(|n| n.contains("different values")),
        "{:?}",
        series.notes
    );
    // And the ratio is computed from the settled terms.
    let v = p.value.unwrap();
    assert!(
        (v - 100.0 * 4540.25 / 28784.194444444445).abs() < 1e-9,
        "{v}"
    );
}

/// A bucket seen once, identically, is NOT revised. Without this the flag would
/// be decoration that fires on everything.
#[test]
fn an_unrevised_bucket_is_not_flagged() {
    let series = build(vec![
        snap("a", json!([bucket(14 * H, 10.0, 100.0)])),
        snap(
            "b",
            json!([bucket(14 * H, 10.0, 100.0), bucket(15 * H, 20.0, 100.0)]),
        ),
    ]);
    assert!(
        series.points.iter().all(|p| !p.revised),
        "{:?}",
        series.points
    );
    assert!(
        !series.notes.iter().any(|n| n.contains("different values")),
        "{:?}",
        series.notes
    );
}

/// `in_progress` is TEMPORAL, from the supplying snapshot's own clock — not
/// "is this the newest bucket in the log".
///
/// "Is it the newest bucket in the log" assumes every earlier hour was
/// later seen closed, and that fails on any collection gap wider than the
/// 24-hour fetch window: a snapshot at 14:24 sighting the 14:00 hour, then
/// nothing for 43 hours, would report a 24-minute accumulation as a settled
/// hour, unflagged.
#[test]
fn in_progress_is_decided_by_the_supplying_snapshots_clock_not_by_position() {
    // A bucket sighted mid-hour, with a LATER bucket after it, so the positional
    // rule would have called this one settled.
    let series = build(vec![snap_at(
        "at-14-24",
        json!([
            bucket(14 * H, 1986.75, 11951.694444444443),
            bucket(15 * H, 1.0, 10.0)
        ]),
        Some(14 * H + 24 * 60_000), // 14:24, inside the 14:00 bucket
    )]);
    let partial = series.points.iter().find(|p| p.at_ms == 14 * H).unwrap();
    assert_eq!(
        partial.in_progress,
        Some(true),
        "a 24-minute accumulation was reported as a settled hour"
    );
    assert_eq!(
        partial.covered_secs,
        Some(24 * 60),
        "coverage must say how much of the bucket that sighting actually saw"
    );
    assert_eq!(
        partial.window_secs,
        Some(3600),
        "the bucket is still an hour wide; only the coverage differs"
    );
    assert!(
        series
            .notes
            .iter()
            .any(|n| n.contains("partial accumulation"))
    );

    // Control: the same buckets sighted after both closed are settled, with
    // full coverage — so the flag above is a decision, not a constant.
    let settled = build(vec![snap_at(
        "later",
        json!([
            bucket(14 * H, 4540.25, 28784.194444444445),
            bucket(15 * H, 1.0, 10.0)
        ]),
        Some(20 * H),
    )]);
    assert!(
        settled.points.iter().all(|p| p.in_progress == Some(false)),
        "{:?}",
        settled.points
    );
    assert!(settled.points.iter().all(|p| p.covered_secs == Some(3600)));
}

/// A snapshot with no clock cannot establish whether its buckets closed, and
/// that propagates as absent rather than defaulting to "settled" (rule 3).
#[test]
fn a_clockless_snapshot_yields_unknown_closedness() {
    let series = build(vec![snap_at(
        "no-clock",
        json!([bucket(14 * H, 1.0, 10.0), bucket(15 * H, 1.0, 10.0)]),
        None,
    )]);
    assert!(series.points.iter().all(|p| p.in_progress.is_none()));
    assert!(series.points.iter().all(|p| p.covered_secs.is_none()));
    assert!(
        series.notes.iter().any(|n| n.contains("UNKNOWABLE")),
        "{:?}",
        series.notes
    );
}

/// `tests/fixtures/rpt.json` is the committed capture of
/// `report_hourly_ap`. All 676 rows carry `tx_retries`; **ZERO** carry
/// `wifi_tx_attempts` — it was taken under a different `attrs` request. A
/// static "BOTH terms are in the payload" note over that input would be
/// false: the denominator is requested by `collect`, not guaranteed by the
/// endpoint.
#[test]
fn the_committed_capture_of_this_endpoint_is_missing_the_denominator_and_we_say_so() {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("rpt.json"),
    )
    .expect("the committed capture must exist");
    let body: Value = serde_json::from_str(&raw).unwrap();
    let rows = body.get("data").and_then(Value::as_array).unwrap().clone();
    // Premise, asserted so this test fails loudly if the fixture ever gains the
    // field rather than silently becoming vacuous.
    assert!(
        rows.iter().all(|r| r.get("wifi_tx_attempts").is_none()),
        "the fixture gained a denominator; this test's premise is gone"
    );
    let ap = rows[0]
        .get("ap")
        .and_then(Value::as_str)
        .unwrap()
        .to_string();

    let pairs = vec![snap("fixture", Value::Array(rows))];
    let (refs, snaps): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
    let series = retry_pct(&refs, &snaps, &ap);

    assert!(
        !series.points.is_empty(),
        "the capture has rows for this AP"
    );
    assert!(
        series.points.iter().all(|p| p.value.is_none()),
        "a ratio was invented without a denominator"
    );
    assert!(
        series
            .notes
            .iter()
            .any(|n| n.contains("NO wifi_tx_attempts")),
        "the missing denominator was not reported: {:?}",
        series.notes
    );
}

/// The window is MEASURED from bucket spacing, never assumed. Rule 5: a number
/// without its window is not a measurement, and extrapolating across a window
/// whose shape you guessed is a logged defect class here.
#[test]
fn the_window_is_claimed_only_when_spacing_demonstrates_it() {
    let uniform = build(vec![snap(
        "a",
        json!([bucket(14 * H, 1.0, 10.0), bucket(15 * H, 1.0, 10.0)]),
    )]);
    assert!(uniform.points.iter().all(|p| p.window_secs == Some(3600)));
    // Spacing establishes contiguous tiling and NOT aggregation shape:
    // evenly spaced EWMA readings look identical. The series states what
    // spacing does and does not show.
    assert!(
        uniform
            .notes
            .iter()
            .any(|n| n.contains("says nothing about the aggregation's shape")),
        "spacing was allowed to imply a shape: {:?}",
        uniform.notes
    );

    // GAPPED, not irregular. 14/15/18 has spacings {1h, 3h}, and 3h is a
    // whole multiple of 1h: that is what contiguous hourly buckets look like
    // when two were not observed. The width IS claimable, and refusing to
    // claim it is not conservatism — it cascades, because
    // `window_secs: None` also disables `in_progress` and `covered_secs` for
    // every point in the series.
    let gapped = build(vec![snap(
        "a",
        json!([
            bucket(14 * H, 1.0, 10.0),
            bucket(15 * H, 1.0, 10.0),
            bucket(18 * H, 1.0, 10.0)
        ]),
    )]);
    assert!(
        gapped.points.iter().all(|p| p.window_secs == Some(3600)),
        "a gap withdrew a width that the spacings still demonstrate"
    );
    assert!(
        gapped.points.iter().all(|p| p.in_progress == Some(false)),
        "the width cascade is back: in-progress went unknowable across a gapped series"
    );
    assert!(
        gapped
            .notes
            .iter()
            .any(|n| n.contains("NOT contiguous") && n.contains("absent is not quiet")),
        "the gap was absorbed silently: {:?}",
        gapped.notes
    );
    // ...and the narrower bucket that spacing alone cannot rule out is stated.
    assert!(
        gapped
            .notes
            .iter()
            .any(|n| n.contains("SMALLEST observed spacing")),
        "{:?}",
        gapped.notes
    );

    // TRULY irregular: {1h, 1.5h} share no base, so no width is claimable.
    let irregular = build(vec![snap(
        "a",
        json!([
            bucket(14 * H, 1.0, 10.0),
            bucket(15 * H, 1.0, 10.0),
            bucket(16 * H + H / 2, 1.0, 10.0)
        ]),
    )]);
    assert!(
        irregular.points.iter().all(|p| p.window_secs.is_none()),
        "irregular spacing was reported as a bucket width"
    );
    assert!(
        irregular
            .notes
            .iter()
            .any(|n| n.contains("do not share a common base spacing")),
        "{:?}",
        irregular.notes
    );
    // The absence must be blamed on the WIDTH, never on a clock these snapshots
    // have: "supplying snapshot had no clock" would be a false cause.
    assert!(
        irregular
            .points
            .iter()
            .all(|p| p.supplier_had_clock == Some(true)),
        "a snapshot with a clock was recorded as clockless"
    );
    assert!(
        irregular
            .notes
            .iter()
            .any(|n| n.contains("NOT of a missing clock")),
        "{:?}",
        irregular.notes
    );
    assert!(
        !irregular
            .notes
            .iter()
            .any(|n| n.contains("came from a snapshot with no clock")),
        "blamed a clock that was present: {:?}",
        irregular.notes
    );

    // A SINGLE bucket proves no cadence.
    let one = build(vec![snap("a", json!([bucket(14 * H, 1.0, 10.0)]))]);
    assert!(
        one.points[0].window_secs.is_none(),
        "one point claimed a window"
    );
}

/// An hour with no transmit attempts has NO retry rate. Reporting 0% would say
/// "measured, and it was fine" about an hour nothing was measured in (rule 3).
#[test]
fn a_width_inferred_from_spacing_can_only_be_too_wide_and_too_wide_withholds() {
    // Hourly buckets of which only every other one was ever collected. Bucket
    // starts are whole multiples of the true width, so the smallest spacing
    // seen (two hours) can overstate the width and never understate it.
    let rows = json!([
        bucket(14 * H, 1.0, 10.0),
        bucket(16 * H, 1.0, 10.0),
        bucket(18 * H, 1.0, 10.0)
    ]);
    let last = |seen_at_ms: u64| {
        let series = build(vec![snap_at("a", rows.clone(), Some(seen_at_ms))]);
        let point = series.points.last().unwrap().clone();
        (point, series.notes)
    };

    // Seen 90 minutes after the last bucket opened: an hourly bucket has
    // closed, a two-hour one has not. The reading is withheld as in progress.
    let (point, notes) = last(18 * H + 90 * 60_000);
    assert_eq!(point.window_secs, Some(7200));
    assert_eq!(point.in_progress, Some(true));
    assert_eq!(point.covered_secs, Some(5400));
    assert!(
        notes
            .iter()
            .any(|n| n.contains("a narrower true bucket cannot be ruled out")),
        "the width was stated without saying it may be too wide: {notes:#?}"
    );

    // Control: once two hours have passed it is settled under either width.
    let (point, _) = last(20 * H);
    assert_eq!(point.in_progress, Some(false));
}

#[test]
fn a_zero_denominator_is_absent_not_zero_percent() {
    let series = build(vec![snap(
        "a",
        json!([bucket(14 * H, 0.0, 0.0), bucket(15 * H, 5.0, 100.0)]),
    )]);
    let zero = series.points.iter().find(|p| p.at_ms == 14 * H).unwrap();
    assert_eq!(zero.value, None, "a rate was invented for an idle hour");
    assert_eq!(
        zero.denominator,
        Some(0.0),
        "but the measured terms are still reported"
    );
    // Control: the sibling bucket does produce a value.
    assert!(series.points.iter().any(|p| p.value.is_some()));
}

/// Missing terms propagate as absent. A bucket carrying only one side of the
/// ratio is not a zero and not an error — it is a bucket we cannot rate.
#[test]
fn a_bucket_missing_a_term_yields_no_value_but_keeps_the_one_it_has() {
    let series = build(vec![snap(
        "a",
        json!([{"ap": AP, "time": 14 * H, "wifi_tx_attempts": 100.0}]),
    )]);
    let p = &series.points[0];
    assert_eq!(p.value, None);
    assert_eq!(p.numerator, None);
    assert_eq!(p.denominator, Some(100.0));
}

/// A snapshot with no hourly surface is an UNOBSERVED interval, not a quiet one.
/// `collect` skips the endpoint when the wall clock is unavailable, so this is a
/// real state, and the count must be stated rather than absorbed.
#[test]
fn snapshots_without_the_surface_are_counted_not_absorbed() {
    let rs = Ruleset::embedded().unwrap();
    let mut bare = Map::new();
    bare.insert("stat_device".to_string(), json!({"data": []}));
    let projection = uniscope::log::config_projection(&bare, &rs);
    let blind = (
        SnapshotRef {
            path: PathBuf::from("blind.json.zst"),
            stamp: "blind".to_string(),
            integrity_hash: "x".to_string(),
        },
        Snapshot {
            schema: SCHEMA,
            collector: "test".to_string(),
            controller: ControllerInfo {
                base_url: "https://192.0.2.1".to_string(),
                site_internal_name: "default".to_string(),
                version: None,
            },
            collected_at_ms: Some(1_000 * H),
            duration_ms: 1,
            drift_hash: drift_hash(&projection),
            drift_basis: drift_basis(&rs),
            fetches: vec![],
            responses: bare,
        },
    );
    let series = build(vec![blind, snap("a", json!([bucket(14 * H, 1.0, 10.0)]))]);
    assert_eq!(series.points.len(), 1);
    assert!(
        series
            .notes
            .iter()
            .any(|n| n.contains("no report_hourly_ap surface") && n.contains("not quiet")),
        "{:?}",
        series.notes
    );
}

/// The fractional-counter caveat is unconditional: it is a property of the
/// vendor's payload, not of any particular log, so it must never be omitted.
/// And the raw terms travel so a reader can see they are non-integer.
#[test]
fn the_fractional_counter_caveat_always_travels() {
    let series = build(vec![snap(
        "a",
        json!([bucket(14 * H, 128539.73458073456, 637247.4927234928)]),
    )]);
    assert!(
        series.notes.iter().any(|n| n.contains("FRACTIONAL")),
        "the derived-inputs caveat was dropped: {:?}",
        series.notes
    );
    let p = &series.points[0];
    assert_eq!(p.numerator, Some(128539.73458073456));
    assert_eq!(p.denominator, Some(637247.4927234928));
}

/// Rows for other APs must not leak into a subject's series, and `subjects`
/// must enumerate what the log actually holds.
#[test]
fn a_series_is_about_exactly_one_subject() {
    let rows = json!([
        bucket(14 * H, 1.0, 10.0),
        {"ap": "02:00:00:00:04:a2", "time": 14 * H, "tx_retries": 99.0, "wifi_tx_attempts": 100.0}
    ]);
    let pairs = vec![snap("a", rows)];
    let (refs, snaps): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
    let series = retry_pct(&refs, &snaps, AP);
    assert_eq!(series.points.len(), 1);
    assert_eq!(
        series.points[0].denominator,
        Some(10.0),
        "another AP's row leaked in"
    );
    assert_eq!(
        subjects(&snaps, METRIC_RETRY_PCT),
        vec![
            "02:00:00:00:01:e8".to_string(),
            "02:00:00:00:04:a2".to_string()
        ]
    );
}

/// The metric's meaning travels in the output. A consumer with no common sense
/// (the agent) must not have to infer that this is an AP-vantage transmit-side
/// figure that says nothing about any individual client.
#[test]
fn the_metric_declares_what_it_does_not_measure() {
    let series = build(vec![snap("a", json!([bucket(14 * H, 1.0, 10.0)]))]);
    assert_eq!(series.metric, METRIC_RETRY_PCT);
    for must in [
        "TRANSMIT-side",
        "nothing about any individual client",
        // That wifi_tx_attempts is the base of tx_retries is REASONED, not
        // documented: a vendor "attempt" is measurably not a frame (`vap_table`
        // shows attempts at 0.02-0.45x tx_packets), so the meaning string must
        // not present the pairing as settled.
        "REASONED",
        // And it must NOT assert that both terms were present: that is a
        // property of collect's attrs list, reported per series in the notes.
        "reported per series in the notes",
    ] {
        assert!(
            series.metric_meaning.contains(must),
            "the metric's stated meaning dropped {must:?}"
        );
    }
    assert!(
        !series
            .metric_meaning
            .contains("BOTH terms are in the payload"),
        "the meaning string asserts a payload property it cannot know"
    );
}

/// CLI: an unknown metric or subject must REFUSE with the list, never return an
/// empty series — an empty result reads as "measured, nothing there".
#[test]
fn the_cli_refuses_unknown_metrics_and_subjects_rather_than_returning_empty() {
    let dir = common::unique_scratch("seriescli");
    let store = uniscope::log::SnapshotStore::open(&dir, "default").unwrap();
    let rs = Ruleset::embedded().unwrap();
    let (_, s) = snap(
        "a",
        json!([bucket(13 * H, 1.0, 10.0), bucket(14 * H, 2.0, 10.0)]),
    );
    store.append(&s, &rs).unwrap();

    let (code, _, err) = run_series_cli(&dir, &["--metric", "ap.invented_by_dan"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("unknown metric"), "{err}");

    let (code, _, err) = run_series_cli(&dir, &["--subject", "aa:bb:cc:dd:ee:ff"]);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("Known subjects"), "{err}");
    assert!(
        err.contains(AP),
        "the refusal must list what IS available: {err}"
    );

    // ...and the happy paths work, so the refusals above are decisions.
    let (code, out, err) = run_series_cli(&dir, &[]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.contains(AP) && out.contains("SUBJECT") && out.contains("MEDIAN"),
        "{out}"
    );

    // Subject-table JSON mode (`--json` without `--subject`) emits versioned
    // subject summaries without human text leaking.
    let (code, out, err) = run_series_cli(&dir, &["--json"]);
    assert_eq!(code, 0, "{err}");
    let subj_report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(subj_report["schema"], 1);
    assert_eq!(subj_report["metric"], "ap.tx_retry_pct");
    assert_eq!(subj_report["subjects"][0]["subject"], AP);
    assert!(subj_report["subjects"][0]["summary"]["median"].is_number());

    // Subject-table `--since` + `--json` together emit window bounds + subject
    // summaries cleanly, and `--since` refuses when 0 of N known subjects have
    // points inside that window.
    let (code, out, err) = run_series_cli(&dir, &["--since", "1000h"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(AP) && out.contains("LAST_POINT"), "{out}");
    let (code, since_json_out, err) = run_series_cli(&dir, &["--since", "1000h", "--json"]);
    assert_eq!(code, 0, "{err}");
    let since_json: Value = serde_json::from_str(&since_json_out).unwrap();
    assert_eq!(since_json["window"]["since_ms"], 1000 * H);
    assert!(since_json["window"].get("total_points").is_none());
    assert_eq!(since_json["subjects"][0]["usable_points"], 2);
    assert_eq!(since_json["subjects"][0]["last_point_at_ms"], 14 * H);

    let (code, empty_win_out, empty_win_err) = run_series_cli(&dir, &["--since", "1h"]);
    assert_eq!(
        code, 2,
        "empty --since subject window must refuse: {empty_win_err}"
    );
    assert!(empty_win_out.is_empty(), "{empty_win_out}");
    assert!(
        empty_win_err.contains("0 of 1 known subject(s)")
            && empty_win_err.contains("unobserved, not quiet"),
        "{empty_win_err}"
    );

    // Observed-but-unresolved window (two co-temporal conflicting sightings at
    // the newest timestamp): subject discovery must report "unresolved, not quiet"
    // rather than mislabeling it "unobserved".
    let tie_dir = common::unique_scratch("series-subj-unresolved");
    let tie_store = uniscope::log::SnapshotStore::open(&tie_dir, "default").unwrap();
    let (_, tie_a) = snap_at("t1", json!([bucket(20 * H, 1.0, 10.0)]), Some(21 * H));
    let (_, tie_b) = snap_at("t2", json!([bucket(20 * H, 5.0, 10.0)]), Some(21 * H));
    tie_store.append(&tie_a, &rs).unwrap();
    tie_store.append(&tie_b, &rs).unwrap();
    let (code, tie_out, tie_err) = run_series_cli(&tie_dir, &["--since", "2h"]);
    assert_eq!(code, 2, "unresolved subject window must refuse: {tie_err}");
    assert!(tie_out.is_empty(), "{tie_out}");
    assert!(
        tie_err.contains("unresolved, not quiet") && !tie_err.contains("unobserved"),
        "unresolved sightings mislabeled as unobserved: {tie_err}"
    );
    let (code, tie_full_json, tie_full_err) = run_series_cli(&tie_dir, &["--json"]);
    assert_eq!(code, 0, "{tie_full_err}");
    let tie_parsed: Value = serde_json::from_str(&tie_full_json).unwrap();
    assert_eq!(
        tie_parsed["subjects"][0]["unorderable_point_labels"], 1,
        "full-log JSON subject discovery lost unorderable_point_labels: {tie_full_json}"
    );
    std::fs::remove_dir_all(&tie_dir).ok();

    // Single-subject JSON + human series carry `summary` quartile statistics.
    let (code, out, err) = run_series_cli(&dir, &["--subject", AP, "--json"]);
    assert_eq!(code, 0, "{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["schema"], 3);
    assert_eq!(report["metric"], "ap.tx_retry_pct");
    assert_eq!(report["source"], "vendor_bucketed");
    assert!(report["selection"].is_null());
    assert!(report["summary"]["usable_points"].as_u64().unwrap() >= 1);
    assert!(report["summary"]["median"].is_number());

    let (code, human_series, err) = run_series_cli(&dir, &["--subject", AP]);
    assert_eq!(code, 0, "{err}");
    assert!(human_series.contains("  summary ("), "{human_series}");

    // `--list-metrics --json` still conflicts cleanly (rc=2, empty stdout).
    let (code, out, err) = run_series_cli(&dir, &["--list-metrics", "--json"]);
    assert_eq!(code, 2, "flags were silently ignored: {err}");
    assert!(out.is_empty(), "human text leaked into machine mode: {out}");
    assert!(err.contains("cannot be used"), "{err}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn series_since_filters_point_starts_without_forgetting_full_corpus_metrology() {
    let dir = common::unique_scratch("series-since");
    let store = uniscope::log::SnapshotStore::open(&dir, "default").unwrap();
    let rs = Ruleset::embedded().unwrap();

    // The clockless artifact is placeable nowhere on the corpus axis. It is a
    // counted limitation, not a reason to move the anchor or invent a clock.
    let (_, clockless) = snap_at(
        "ignored",
        json!([
            bucket(13 * H, 1.0, 10.0),
            // This conflicts with a clocked sighting. Its value is unusable,
            // but its start still proves that a bucket overlaps the lower edge.
            bucket(17 * H, 9.0, 10.0)
        ]),
        None,
    );
    store.append(&clockless, &rs).unwrap();

    let (_, first) = snap_at(
        "ignored",
        json!([
            bucket(14 * H, 1.0, 10.0),
            {"ap": AP, "time": 15 * H, "tx_retries": 1.0},
            bucket(16 * H, 1.0, 10.0),
            bucket(17 * H, 1.0, 10.0)
        ]),
        Some(17 * H + 20 * 60_000),
    );
    store.append(&first, &rs).unwrap();

    let (_, latest) = snap_at(
        "ignored",
        json!([
            // Revision outside the selected window: its note must not claim a
            // displayed point was revised.
            bucket(14 * H, 2.0, 10.0),
            bucket(16 * H, 1.0, 10.0),
            bucket(17 * H, 1.0, 10.0),
            bucket(18 * H, 1.0, 10.0),
            // A future-labelled row is outside the upper edge.
            bucket(19 * H, 1.0, 10.0)
        ]),
        Some(18 * H + 30 * 60_000 + 999),
    );
    let anchor_ref = store.append(&latest, &rs).unwrap();

    let (code, out, err) = run_series_cli(
        &dir,
        &[
            "--metric",
            METRIC_RETRY_PCT,
            "--subject",
            AP,
            "--since",
            "1h",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["schema"], 3);
    let selection = &report["selection"];
    assert_eq!(selection["since_ms"], H);
    assert_eq!(selection["anchor_ms"], 18 * H + 30 * 60_000 + 999);
    assert_eq!(selection["start_inclusive_ms"], 17 * H + 30 * 60_000 + 999);
    assert_eq!(selection["anchor_snapshot_stamp"], anchor_ref.stamp);
    assert_eq!(
        selection["anchor_snapshot_integrity_hash"],
        anchor_ref.integrity_hash
    );
    assert_eq!(selection["clockless_snapshots"], 1);
    assert_eq!(selection["total_points"], 6);
    assert_eq!(selection["overlapping_buckets_excluded"], 1);
    let points = report["points"].as_array().unwrap();
    assert_eq!(
        points.len(),
        1,
        "both window edges were not enforced: {report:#}"
    );
    assert_eq!(points[0]["at_ms"], 18 * H);
    assert_eq!(points[0]["window_secs"], 3600);
    assert_eq!(points[0]["covered_secs"], 1800);
    assert_eq!(points[0]["in_progress"], true);
    assert!(
        !report["notes"].as_array().unwrap().iter().any(|note| note
            .as_str()
            .is_some_and(|text| text.contains("different values"))),
        "an out-of-window revision was attributed to selected points: {report:#}"
    );
    assert!(
        report["notes"].as_array().unwrap().iter().any(|note| note
            .as_str()
            .is_some_and(|text| text.contains("overlap") && text.contains("START"))),
        "the excluded overlapping bucket vanished: {report:#}"
    );
    assert!(
        report["notes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|note| note.as_str().is_some_and(
                |text| text.contains("missing-term") && text.contains("FULL source corpus")
            )),
        "the out-of-window missing denominator has no scope label: {report:#}"
    );

    let (code, human, err) = run_series_cli(
        &dir,
        &[
            "--metric",
            METRIC_RETRY_PCT,
            "--subject",
            AP,
            "--since",
            "1h",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let exact_bounds = format!(
        "{} .. {} inclusive",
        17 * H + 30 * 60_000 + 999,
        18 * H + 30 * 60_000 + 999
    );
    for expected in [
        "--since 1h",
        "selected 1 of 6 point(s)",
        "1970-01-01T17:30:00.999Z .. 1970-01-01T18:30:00.999Z inclusive",
        &exact_bounds,
        &anchor_ref.stamp,
        &anchor_ref.integrity_hash,
        "bucket START",
        "1 overlapping earlier vendor bucket(s) excluded",
        "1 clockless snapshot(s)",
    ] {
        assert!(human.contains(expected), "missing {expected:?}: {human}");
    }

    // The subject exists, but no point starts at the exact anchor. That is an
    // unobserved selection, not a successful zero-valued measurement.
    let (code, out, err) = run_series_cli(
        &dir,
        &[
            "--metric",
            METRIC_RETRY_PCT,
            "--subject",
            AP,
            "--since",
            "0h",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{err}");
    assert!(out.is_empty(), "an empty measurement was emitted: {out}");
    assert!(
        err.contains("known subject") && err.contains("no points") && err.contains("omit --since"),
        "{err}"
    );

    for invalid in ["90m", "7μ", "18446744073709551615d"] {
        let (code, out, err) = run_series_cli(
            &dir,
            &[
                "--metric",
                METRIC_RETRY_PCT,
                "--subject",
                AP,
                "--since",
                invalid,
            ],
        );
        assert_eq!(code, 2, "{invalid}: {err}");
        assert!(out.is_empty(), "{invalid}: {out}");
        assert!(err.contains("use forms like 7d or 36h"), "{invalid}: {err}");
    }

    let all_clockless_dir = common::unique_scratch("series-since-clockless");
    let all_clockless_store =
        uniscope::log::SnapshotStore::open(&all_clockless_dir, "default").unwrap();
    all_clockless_store.append(&clockless, &rs).unwrap();
    let (code, _, err) = run_series_cli(
        &all_clockless_dir,
        &[
            "--metric",
            METRIC_RETRY_PCT,
            "--subject",
            AP,
            "--since",
            "1h",
        ],
    );
    assert_eq!(code, 2);
    assert!(err.contains("no snapshot carries a body clock"), "{err}");

    let ambiguous_dir = common::unique_scratch("series-since-ambiguous");
    let ambiguous_store = uniscope::log::SnapshotStore::open(&ambiguous_dir, "default").unwrap();
    for numerator in [1.0, 9.0] {
        let (_, snapshot) = snap_at(
            "co-temporal",
            json!([bucket(20 * H, numerator, 10.0)]),
            Some(20 * H),
        );
        ambiguous_store.append(&snapshot, &rs).unwrap();
    }
    let (code, out, err) = run_series_cli(
        &ambiguous_dir,
        &[
            "--metric",
            METRIC_RETRY_PCT,
            "--subject",
            AP,
            "--since",
            "0h",
            "--json",
        ],
    );
    assert_eq!(code, 2, "{err}");
    assert!(
        out.is_empty(),
        "an unresolved measurement was emitted: {out}"
    );
    assert!(
        err.contains("1 point label(s)")
            && err.contains("unique latest value")
            && err.contains("unresolved, not quiet")
            && !err.contains("window is unobserved"),
        "an observed ambiguity was mislabeled as no observation: {err}"
    );

    std::fs::remove_dir_all(&dir).ok();
    std::fs::remove_dir_all(&all_clockless_dir).ok();
    std::fs::remove_dir_all(&ambiguous_dir).ok();
}

#[test]
fn series_since_includes_both_edges_for_snapshot_sampled_points() {
    const DEVICE: &str = "aa:bb:cc:dd:ee:01";
    let sample = |at, cpu| {
        let (reference, mut snapshot) = snap_at("sample", json!([]), Some(at));
        snapshot.responses.remove("report_hourly_ap");
        snapshot.responses.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": DEVICE, "system-stats": {"cpu": cpu}}]}),
        );
        (reference, snapshot)
    };
    let (refs, snapshots): (Vec<_>, Vec<_>) = [(10 * H, "10"), (11 * H, "20"), (12 * H, "30")]
        .into_iter()
        .map(|(at, cpu)| sample(at, cpu))
        .unzip();
    let selection = uniscope::series::SeriesSelection::trailing(H, 12 * H, &refs[2], 0);
    let series = uniscope::series::build_named_selected(
        &refs,
        &snapshots,
        DEVICE,
        METRIC_DEVICE_CPU,
        selection,
    )
    .unwrap();

    assert_eq!(
        series
            .points
            .iter()
            .map(|point| point.at_ms)
            .collect::<Vec<_>>(),
        vec![11 * H, 12 * H],
        "the inclusive lower or upper edge was dropped"
    );
    assert!(
        series
            .points
            .iter()
            .all(|point| point.window_secs == Some(3600))
    );
    let human = uniscope::series::render_human(&series);
    assert!(
        human.contains("sampled at 1h00m cadence; covers no span"),
        "a sampled instant was rendered as a bucket: {human}"
    );
    assert!(!human.contains("[60m bucket]"), "{human}");
    for forbidden in ["bucket starts", "bucket width", "tile contiguously"] {
        assert!(
            series.notes.iter().all(|note| !note.contains(forbidden)),
            "sampled instants inherited vendor-bucket metrology {forbidden:?}: {:?}",
            series.notes
        );
    }
    assert!(
        series
            .notes
            .iter()
            .any(|note| note.contains("sampling spacing") && note.contains("covers no interval")),
        "sampled cadence semantics are absent: {:?}",
        series.notes
    );
    let one = uniscope::series::build_named(&refs[..1], &snapshots[..1], DEVICE, METRIC_DEVICE_CPU)
        .unwrap();
    assert!(
        one.notes.iter().all(|note| !note.contains("bucket"))
            && one
                .notes
                .iter()
                .any(|note| note.contains("fewer than two samples")),
        "one sampled instant inherited bucket semantics: {:?}",
        one.notes
    );

    // Both intervals floor to 60 seconds, but neither is a 60-second cadence.
    // Width inference must compare the recorded millisecond labels first.
    let (jittered_refs, jittered_snapshots): (Vec<_>, Vec<_>) = [
        (10 * H, "10"),
        (10 * H + 60_100, "20"),
        (10 * H + 121_000, "30"),
    ]
    .into_iter()
    .map(|(at, cpu)| sample(at, cpu))
    .unzip();
    let jittered = uniscope::series::build_named(
        &jittered_refs,
        &jittered_snapshots,
        DEVICE,
        METRIC_DEVICE_CPU,
    )
    .unwrap();
    assert!(
        jittered
            .points
            .iter()
            .all(|point| point.window_secs.is_none())
            && jittered
                .notes
                .iter()
                .any(|note| note.contains("no cadence is claimed")),
        "millisecond residue was truncated into a false cadence: {jittered:#?}"
    );

    // A zero-width trailing window can succeed for a sampled point at the
    // anchor. That is the only honest fixture for `0h` output round-tripping.
    let dir = common::unique_scratch("series-sampled-zero");
    let store = uniscope::log::SnapshotStore::open(&dir, "default").unwrap();
    let ruleset = Ruleset::embedded().unwrap();
    let (_, mut at_anchor) = sample(10 * H + 999, "40");
    at_anchor.drift_hash = drift_hash(&uniscope::log::config_projection(
        &at_anchor.responses,
        &ruleset,
    ));
    store.append(&at_anchor, &ruleset).unwrap();
    let args = [
        "--metric",
        METRIC_DEVICE_CPU,
        "--subject",
        DEVICE,
        "--since",
        "0h",
    ];
    let (code, human, err) = run_series_cli(&dir, &args);
    assert_eq!(code, 0, "{err}");
    let emitted_since = human
        .lines()
        .find_map(|line| line.strip_prefix("request: --since "))
        .expect("human selection prints a copyable --since value");
    assert_eq!(emitted_since, "0h", "duration output did not canonicalize");
    assert!(
        human.lines().any(|line| {
            line.starts_with("  1970-01-01T10:00:00.999Z") && line.contains("covers no span")
        }),
        "the sampled point label lost millisecond precision: {human}"
    );
    let round_trip_args = [
        "--metric",
        METRIC_DEVICE_CPU,
        "--subject",
        DEVICE,
        "--since",
        emitted_since,
    ];
    let (round_trip_code, _, round_trip_err) = run_series_cli(&dir, &round_trip_args);
    assert_eq!(round_trip_code, 0, "{round_trip_err}");
    std::fs::remove_dir_all(&dir).ok();

    let selection = series.selection.unwrap();
    assert_eq!(selection.total_points, 3);
    assert_eq!(selection.overlapping_buckets_excluded, None);
}

#[test]
fn a_latest_sighting_requires_an_orderable_body_clock() {
    let unknown_vs_known = build(vec![
        snap_at("clockless", json!([bucket(14 * H, 1.0, 10.0)]), None),
        snap_at(
            "clocked",
            json!([bucket(14 * H, 9.0, 10.0), bucket(15 * H, 1.0, 10.0)]),
            Some(100 * H),
        ),
    ]);
    assert!(
        unknown_vs_known
            .points
            .iter()
            .all(|point| point.at_ms != 14 * H),
        "a clockless sighting was ordered relative to a clocked one"
    );
    assert!(
        unknown_vs_known
            .points
            .iter()
            .any(|point| point.at_ms == 15 * H),
        "the ambiguity classifier dropped an independent control bucket"
    );

    let cotemporal_conflict = build(vec![
        snap_at("same-a", json!([bucket(14 * H, 1.0, 10.0)]), Some(100 * H)),
        snap_at(
            "same-b",
            json!([bucket(14 * H, 9.0, 10.0), bucket(15 * H, 1.0, 10.0)]),
            Some(100 * H),
        ),
    ]);
    assert!(
        cotemporal_conflict
            .points
            .iter()
            .all(|point| point.at_ms != 14 * H),
        "an integrity hash was treated as temporal evidence"
    );
    assert!(
        cotemporal_conflict
            .notes
            .iter()
            .any(|note| note.contains("no orderable latest sighting") && note.contains('1')),
        "the omitted ambiguity vanished: {:?}",
        cotemporal_conflict.notes
    );

    // Equal terms at the same body clock are equivalent: choosing either does
    // not change the measurement. The classifier is not a blanket tie-dropper.
    let equivalent = build(vec![
        snap_at("same-a", json!([bucket(14 * H, 1.0, 10.0)]), Some(100 * H)),
        snap_at("same-b", json!([bucket(14 * H, 1.0, 10.0)]), Some(100 * H)),
    ]);
    assert_eq!(equivalent.points.len(), 1);
}

#[test]
fn unknown_vendor_width_makes_overlap_unavailable_not_zero() {
    let pairs = vec![snap_at(
        "irregular",
        json!([
            bucket(10 * H, 1.0, 10.0),
            bucket(10 * H + 40 * 60_000, 1.0, 10.0),
            bucket(11 * H + 30 * 60_000, 1.0, 10.0)
        ]),
        Some(12 * H),
    )];
    let (refs, snapshots): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
    let selection = uniscope::series::SeriesSelection::trailing(H, 12 * H, &refs[0], 0);
    let series =
        uniscope::series::build_named_selected(&refs, &snapshots, AP, METRIC_RETRY_PCT, selection)
            .unwrap();
    assert_eq!(series.points.len(), 1);
    assert_eq!(
        series
            .selection
            .as_ref()
            .unwrap()
            .overlapping_buckets_excluded,
        None
    );
    let encoded = serde_json::to_value(&series).unwrap();
    assert_eq!(
        encoded["selection"].get("overlapping_buckets_excluded"),
        Some(&Value::Null),
        "unknown overlap must be explicit JSON null, not an omitted key or zero"
    );
    let human = uniscope::series::render_human(&series);
    assert!(
        human.contains("overlap unknowable: vendor bucket width is unknown"),
        "unknown overlap became a zero or silence: {human}"
    );
}

#[test]
fn series_cli_orders_same_second_sightings_by_body_clock() {
    let dir = common::unique_scratch("series-same-second");
    let store = uniscope::log::SnapshotStore::open(&dir, "default").unwrap();
    let rs = Ruleset::embedded().unwrap();
    let base = 100 * H;
    let mut newest_offset = 0u64;
    let mut newest_ref = None;
    for offset in 0..32u64 {
        let (_, snapshot) = snap_at(
            "ignored",
            json!([bucket(14 * H, (offset + 1) as f64, 100.0)]),
            Some(base + offset),
        );
        let stored = store.append(&snapshot, &rs).unwrap();
        newest_offset = offset;
        newest_ref = Some(stored);
    }
    // Keep extending within the same second if SHA-256 hash order happened to
    // place `newest_at` at the first or last filename slot (`2/N` chance on any
    // ruleset fingerprint change).
    let listed_times = || -> Vec<u64> {
        store
            .list()
            .unwrap()
            .snapshots
            .iter()
            .map(|reference| store.load(reference).unwrap().collected_at_ms.unwrap())
            .collect()
    };
    while newest_offset < 64 {
        let times = listed_times();
        let newest_at = base + newest_offset;
        if times.first() != Some(&newest_at) && times.last() != Some(&newest_at) {
            break;
        }
        newest_offset += 1;
        let (_, snapshot) = snap_at(
            "ignored",
            json!([bucket(14 * H, (newest_offset + 1) as f64, 100.0)]),
            Some(base + newest_offset),
        );
        newest_ref = Some(store.append(&snapshot, &rs).unwrap());
    }
    let newest_ref = newest_ref.unwrap();
    let listed_times = listed_times();
    let newest_at = base + newest_offset;
    assert!(
        listed_times.windows(2).any(|window| window[0] > window[1])
            && listed_times.first() != Some(&newest_at)
            && listed_times.last() != Some(&newest_at),
        "negative control failed: newest body clock sat at a hash-order edge: {listed_times:?}"
    );

    let (code, out, err) = run_series_cli(
        &dir,
        &[
            "--metric",
            METRIC_RETRY_PCT,
            "--subject",
            AP,
            "--since",
            "100h",
            "--json",
        ],
    );
    assert_eq!(code, 0, "{err}");
    let report: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(report["selection"]["anchor_ms"], newest_at);
    assert_eq!(
        report["selection"]["anchor_snapshot_integrity_hash"],
        newest_ref.integrity_hash
    );
    assert_eq!(report["points"][0]["numerator"], (newest_offset + 1) as f64);
    assert_eq!(
        report["points"][0]["from_snapshot_integrity_hash"], newest_ref.integrity_hash,
        "the right sighting was selected but its same-second vantage is ambiguous"
    );

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// The client-vantage metric over report/hourly.user.
// ---------------------------------------------------------------------------

fn usnap(stamp: &str, rows: Value, collected_at_ms: Option<u64>) -> (SnapshotRef, Snapshot) {
    let (r, mut s) = snap_at(stamp, json!([]), collected_at_ms);
    s.responses.remove("report_hourly_ap");
    s.responses
        .insert("report_hourly_user".to_string(), json!({ "data": rows }));
    (r, s)
}

const CLIENT: &str = "02:00:00:00:ba:8d";

fn ubucket(at_ms: u64, signal: Option<f64>) -> Value {
    let mut o = json!({"user": CLIENT, "time": at_ms, "satisfaction": 90.0});
    if let Some(s) = signal {
        o["signal"] = json!(s);
    }
    o
}

fn usignal(pairs: Vec<(SnapshotRef, Snapshot)>) -> uniscope::series::Series {
    let (refs, snaps): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
    uniscope::series::client_signal(&refs, &snaps, CLIENT)
}

/// "Was that client at −80 dBm all afternoon, or only when the microwave
/// ran?" A point read cannot tell those apart and a series can. Measured,
/// snapshot `2026-08-31T06-39-19Z`: a phone had 23 observed hours, ONE of
/// them −86.66 dBm and the other 22 spanning −68.92 to −50.69 — the
/// excursion 17.7 dB below the next-worst hour. A `stat/sta` read taken
/// during that hour would have condemned coverage that is fine.
///
/// The fixture below is synthetic and deliberately so: it pins the
/// DISCRIMINATION, not the live shape.
#[test]
fn a_one_hour_excursion_is_distinguishable_from_a_bad_afternoon() {
    let steady: Vec<Value> = (0..6).map(|i| ubucket((14 + i) * H, Some(-64.0))).collect();
    let mut excursion = steady.clone();
    excursion[3] = ubucket(17 * H, Some(-86.0));

    let flat = usignal(vec![usnap("a", json!(steady), Some(1_000 * H))]);
    let spiky = usignal(vec![usnap("a", json!(excursion), Some(1_000 * H))]);

    // Same subject, same window, same worst-case reading available — but the
    // series shows one excursion where the other shows none. That difference is
    // the whole reason the verb exists.
    assert!(flat.points.iter().all(|p| p.value == Some(-64.0)));
    assert_eq!(
        spiky
            .points
            .iter()
            .filter(|p| p.value < Some(-80.0))
            .count(),
        1
    );
    assert_eq!(spiky.points.len(), 6);
}

/// Four caveats ship WITH the number, because each one is a way a reader would
/// otherwise over-read it. All four were measured or derived this pass.
#[test]
fn the_client_signal_metric_declares_what_it_is_not() {
    let s = usignal(vec![usnap(
        "a",
        json!([ubucket(14 * H, Some(-64.0)), ubucket(15 * H, Some(-65.0))]),
        Some(1_000 * H),
    )]);
    let m = s.metric_meaning;
    // (1) uplink standing in for a downlink decision — the sticky-client
    //     mechanism, not a footnote.
    assert!(m.contains("UPLINK") && m.contains("sticky-client"), "{m}");
    // (2) a mean of a LOGARITHM. Measured: half an hour at −60 and half at −80
    //     averages to −70 dBm but −63 dBm of power, seven dB apart.
    assert!(
        m.contains("LOGARITHMIC") && m.contains("seven dB apart"),
        "{m}"
    );
    // (3) no `ap` field on this surface, so a roam inside the hour averages
    //     different receivers together.
    assert!(m.contains("no `ap` field"), "{m}");
    // (4) not a coverage verdict; four undistinguished mechanisms named.
    assert!(m.contains("not a coverage verdict"), "{m}");
    // The unit reaches the renderer. dBm printed with a `%` suffix is a wrong
    // measurement, not a cosmetic defect.
    assert_eq!(s.unit, " dBm");
    let rendered = uniscope::series::render_human(&s);
    assert!(rendered.contains("-64.00 dBm"), "{rendered}");
    assert!(!rendered.contains("-64.00%"), "{rendered}");
}

/// A signal-less hour is absent, not zero, and NOT silently relabelled "wired".
/// Measured on the live corpus: 8 clients have signal-less hours and one of them
/// has signal-bearing hours too, so the field's absence is not a synonym for the
/// link type. Reporting 0 dBm would be a fabricated near-perfect signal.
#[test]
fn a_missing_signal_is_absent_and_is_not_called_wired() {
    let s = usignal(vec![usnap(
        "a",
        json!([
            ubucket(14 * H, Some(-64.0)),
            ubucket(15 * H, None),
            ubucket(16 * H, Some(-66.0))
        ]),
        Some(1_000 * H),
    )]);
    assert_eq!(s.points[1].value, None, "an absent signal became a number");
    assert!(
        s.points[1].numerator.is_none() && s.points[1].denominator.is_none(),
        "a directly-read metric invented terms it never divided"
    );
    let note = s
        .notes
        .iter()
        .find(|n| n.contains("no `signal`"))
        .unwrap_or_else(|| panic!("{:?}", s.notes));
    assert!(note.contains('1'), "{note}");
    assert!(
        note.contains("wired") && note.contains("not"),
        "the obvious-but-unsafe reading went unstated: {note}"
    );
}

/// `subjects` must be metric-aware: offering AP MACs as candidates for a client
/// metric is a confidently wrong suggestion, which is worse than an empty list.
#[test]
fn candidate_subjects_come_from_the_metrics_own_surface() {
    let (r, s) = snap("apsnap", json!([bucket(14 * H, 1.0, 10.0)]));
    let (r2, s2) = usnap("usersnap", json!([ubucket(14 * H, Some(-64.0))]), None);
    let snaps = vec![s, s2];
    let _ = (r, r2);
    assert_eq!(subjects(&snaps, METRIC_RETRY_PCT), vec![AP.to_string()]);
    assert_eq!(
        subjects(&snaps, uniscope::series::METRIC_CLIENT_SIGNAL),
        vec![CLIENT.to_string()]
    );
    // An unknown metric offers NOTHING rather than a plausible-looking list.
    assert!(subjects(&snaps, "made.up").is_empty());
    assert!(uniscope::series::build_named(&[], &[], CLIENT, "made.up").is_none());
}

/// The code compares all three bit patterns, because a revision that moves
/// the numerator alone must be flagged. Every other fixture revises the
/// RATIO too, so value-bits alone would pass them.
///
/// Two cases where the computed value cannot see the revision at all.
#[test]
fn a_revision_is_detected_on_the_terms_and_not_only_on_the_ratio() {
    // Proportional terms: 100/1000 and 200/2000 are both exactly 10%.
    let scaled = build(vec![
        snap_at("a", json!([bucket(14 * H, 100.0, 1000.0)]), Some(100 * H)),
        snap_at("b", json!([bucket(14 * H, 200.0, 2000.0)]), Some(101 * H)),
    ]);
    assert_eq!(scaled.points[0].value, Some(10.0));
    assert!(
        scaled.points[0].revised,
        "the ratio was identical, so a value-only comparison missed a revision \
         that doubled both terms"
    );

    // Both sightings are VALUELESS (no denominator), so the value is None in
    // each — yet the numerator moved. A value-only comparison sees two Nones.
    let valueless = build(vec![
        snap_at(
            "a",
            json!([{"ap": AP, "time": 14 * H, "tx_retries": 5.0}]),
            Some(100 * H),
        ),
        snap_at(
            "b",
            json!([{"ap": AP, "time": 14 * H, "tx_retries": 9.0}]),
            Some(101 * H),
        ),
    ]);
    assert_eq!(valueless.points[0].value, None);
    assert!(
        valueless.points[0].revised,
        "a numerator-only revision between two valueless sightings went unflagged"
    );
}

/// A snapshot collected at the exact instant a bucket's interval ends has
/// seen ALL of it. Under `<=` that bucket would report `in_progress: true`
/// with `covered_secs == window_secs` — a point that says "partial
/// accumulation" and "I saw the whole thing" at once.
#[test]
fn a_bucket_seen_exactly_at_its_end_instant_is_settled() {
    let series = build(vec![snap_at(
        "a",
        json!([bucket(14 * H, 1.0, 10.0), bucket(15 * H, 1.0, 10.0)]),
        // Exactly the end of the 15:00 bucket.
        Some(16 * H),
    )]);
    let last = series.points.last().unwrap();
    assert_eq!(last.window_secs, Some(3600));
    assert_eq!(
        last.in_progress,
        Some(false),
        "a fully-observed bucket was reported as still in progress"
    );
    assert_eq!(last.covered_secs, Some(3600));
    // The contradiction the boundary would otherwise produce, stated directly.
    assert!(
        !series
            .points
            .iter()
            .any(|p| p.in_progress == Some(true) && p.covered_secs == p.window_secs),
        "a point claims a partial interval while having seen all of it"
    );
}

/// The retry metric's unit is part of the measurement: swapping it for
/// " dBm" would render `37.00 dBm` for a retry percentage.
#[test]
fn the_retry_metric_renders_as_a_percentage() {
    let series = build(vec![snap("a", json!([bucket(14 * H, 37.0, 100.0)]))]);
    assert_eq!(series.unit, "%");
    let rendered = uniscope::series::render_human(&series);
    assert!(rendered.contains("37.00%"), "{rendered}");
    assert!(
        !rendered.contains("dBm"),
        "a retry share rendered in dBm: {rendered}"
    );
}

/// The three lists became one. A name reachable by `metrics()` that `spec_for`
/// cannot resolve was possible when they were maintained separately, and the
/// divergence would have been silent: `series --metric X` would pass the CLI's
/// membership check and then fail to find a spec.
#[test]
fn every_listed_metric_resolves_to_a_spec() {
    let names = uniscope::series::metrics();
    assert_eq!(names.len(), uniscope::series::all_specs().len());
    for name in &names {
        let spec = uniscope::series::all_specs()
            .iter()
            .find(|s| s.name == *name)
            .unwrap_or_else(|| panic!("{name} is listed but has no spec"));
        // A list entry with no unit or no meaning is worse than absent: it
        // renders as a metric a caller can use and says nothing about how.
        assert!(!spec.unit.trim().is_empty(), "{name} has no unit");
        assert!(spec.meaning.len() > 40, "{name} has no meaning");
        assert!(!spec.subject_field.is_empty(), "{name} names no subject");
    }
    // The control: a name that is NOT in the table must not resolve.
    assert!(!names.contains(&"ap.invented_metric"));
}

#[test]
fn cpu_spec_rejects_nan_and_inf_strings() {
    let mut r1 = serde_json::Map::new();
    r1.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": AP, "system-stats": {"cpu": "NaN"}}]}),
    );
    let mut r2 = serde_json::Map::new();
    r2.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": AP, "system-stats": {"cpu": "inf"}}]}),
    );
    let mut r3 = serde_json::Map::new();
    r3.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": AP, "system-stats": {"cpu": "12.5"}}]}),
    );
    let inputs = [
        uniscope::series::SeriesInput {
            frame: None,
            stamp: "s1",
            integrity_hash: None,
            collected_at_ms: Some(10 * H),
            responses: &r1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            frame: None,
            stamp: "s2",
            integrity_hash: None,
            collected_at_ms: Some(11 * H),
            responses: &r2,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            frame: None,
            stamp: "s3",
            integrity_hash: None,
            collected_at_ms: Some(12 * H),
            responses: &r3,
            fetches: &[],
        },
    ];
    let s = uniscope::series::build_from(&inputs, AP, &uniscope::series::CPU_SPEC);
    assert_eq!(s.points[0].value, None, "NaN string decoded as finite CPU");
    assert_eq!(s.points[1].value, None, "inf string decoded as finite CPU");
    assert_eq!(s.points[2].value, Some(12.5));
    let m = uniscope::series::measure(&s, 1, |_| false).unwrap();
    assert_eq!(m.min, 12.5);
    assert_eq!(m.max, 12.5);
}

#[test]
fn retry_spec_distinguishes_absent_numerator_and_zero_denominator() {
    let rows = json!([
        {"ap": AP, "time": 10 * H, "wifi_tx_attempts": 100.0},
        {"ap": AP, "time": 11 * H, "tx_retries": 0.0, "wifi_tx_attempts": 0.0},
        {"ap": AP, "time": 12 * H},
        {"ap": AP, "time": 13 * H, "tx_retries": 1.0, "wifi_tx_attempts": -5.0}
    ]);
    let s = build(vec![snap("a", rows)]);
    assert!(s.points.iter().all(|p| p.value.is_none()));
    assert!(
        s.notes.iter().any(|n| n.contains("without a numerator")),
        "missing numerator not accounted for: {:?}",
        s.notes
    );
    assert!(
        s.notes
            .iter()
            .any(|n| n.contains("neither numerator nor denominator")),
        "missing both terms not accounted for: {:?}",
        s.notes
    );
    assert!(
        s.notes.iter().any(|n| n.contains("zero denominator")),
        "zero denominator not accounted for: {:?}",
        s.notes
    );
    assert!(
        s.notes.iter().any(|n| n.contains("negative denominator")),
        "negative denominator not accounted for: {:?}",
        s.notes
    );
    assert!(
        !s.notes
            .iter()
            .any(|n| n.contains("carried tx_retries but NO wifi_tx_attempts")),
        "falsely blamed missing denominator when numerator was absent: {:?}",
        s.notes
    );
}

#[test]
fn series_index_is_equivalent_to_build_from_across_all_specs_and_edge_cases() {
    use uniscope::log::{FetchOutcome, FetchRecord};
    use uniscope::series::{
        AP_SIGNAL_SPEC, CLIENT_TX_RETRY_SPEC, CPU_SPEC, RADIO_AIRTIME_NOT_SELF_SPEC,
        RADIO_TX_RETRY_SPEC, RATE_SPEC, RETRY_SPEC, SIGNAL_SPEC, SeriesIndex, SeriesInput,
        UPLINK_SPEED_SPEC, WAN_LATENCY_SPEC, all_specs, build_from,
    };

    const AP_2: &str = "02:00:00:00:04:a2";
    const CLIENT_2: &str = "aa:bb:cc:dd:ee:02";

    // Snapshot 1: normal rows + multi-sighting initial values + unparsable vendor row.
    let mut r1 = Map::new();
    r1.insert(
        "report_hourly_ap".to_string(),
        json!({"data": [
            {"ap": AP, "time": 10 * H, "tx_retries": 10.0, "wifi_tx_attempts": 100.0},
            {"ap": AP, "time": 11 * H, "tx_retries": 5.0},
            {"ap": AP, "tx_retries": 1.0, "wifi_tx_attempts": 10.0}, // missing time -> unparsable
            {"ap": AP_2, "time": 10 * H, "tx_retries": 0.0, "wifi_tx_attempts": 0.0}
        ]}),
    );
    r1.insert(
        "report_hourly_user".to_string(),
        json!({"data": [
            {"user": CLIENT, "time": 10 * H, "signal": -65.0},
            {"user": CLIENT, "time": 11 * H}, // missing signal
            {"user": CLIENT, "signal": -70.0}, // missing time -> unparsable
            {"user": CLIENT_2, "time": 10 * H, "signal": -75.0}
        ]}),
    );
    r1.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": CLIENT, "is_wired": false, "rx_rate": 144000.0, "signal": -62.0, "ap_mac": AP, "wifi_tx_retries_percentage": 8.5},
            {"mac": CLIENT_2, "is_wired": true, "signal": -78.0, "wifi_tx_retries_percentage": 5.0} // wired -> retry absent; missing rx_rate & ap_mac
        ]}),
    );
    r1.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": AP,
                "system-stats": {"cpu": "12.5"},
                "uplink": {"type": "wire", "up": true, "speed": 1000},
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "tx_retries_pct": 19.5, "cu_total": 59, "cu_self_rx": 51, "cu_self_tx": 4},
                    {"name": "wifi1", "radio": "na", "tx_retries_pct": "NaN", "cu_total": 10, "cu_self_rx": 6, "cu_self_tx": 5}
                ]
            },
            {"mac": AP_2, "system-stats": {"cpu": "NaN"}, "uplink": {"type": "wireless", "up": true}}
        ]}),
    );
    r1.insert(
        "stat_health".to_string(),
        json!({"data": [
            {"subsystem": "www", "latency": 4.5},
            {"subsystem": "wan", "uptime_stats": {"WAN": {"latency_average": 6.0}}},
            {"subsystem": "wlan", "status": "ok"}
        ]}),
    );

    // Snapshot 2: revised bucket values + second sampled instant.
    let mut r2 = Map::new();
    r2.insert(
        "report_hourly_ap".to_string(),
        json!({"data": [
            {"ap": AP, "time": 10 * H, "tx_retries": 25.0, "wifi_tx_attempts": 200.0},
            {"ap": AP, "time": 12 * H, "tx_retries": 3.0, "wifi_tx_attempts": 100.0}
        ]}),
    );
    r2.insert(
        "report_hourly_user".to_string(),
        json!({"data": [
            {"user": CLIENT, "time": 10 * H, "signal": -68.0},
            {"user": CLIENT, "time": 12 * H, "signal": -60.0}
        ]}),
    );
    r2.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": CLIENT, "is_wired": false, "rx_rate": 288000.0, "signal": -59.0, "ap_mac": AP_2, "wifi_tx_retries_percentage": 3.2},
            {"mac": CLIENT_2, "is_wired": false, "rx_rate": 6000.0, "signal": -80.0, "ap_mac": AP, "wifi_tx_retries_percentage": "NaN"}
        ]}),
    );
    r2.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": AP,
                "system-stats": {"cpu": "18.0"},
                "uplink": {"type": "wire", "up": true, "speed": 100},
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "tx_retries_pct": 11.0, "cu_total": 34, "cu_self_rx": 30, "cu_self_tx": 2},
                    {"name": "wifi1", "radio": "na", "tx_retries_pct": 6.5, "cu_total": 7, "cu_self_rx": 0, "cu_self_tx": 2}
                ]
            },
            {"mac": AP_2, "system-stats": {"cpu": "4.2"}, "uplink": {"type": "wire", "up": true, "speed": 1000}}
        ]}),
    );
    r2.insert(
        "stat_health".to_string(),
        json!({"data": [
            {"subsystem": "www", "extra": {"latency": 5.5}},
            {"subsystem": "wan", "extra": {"uptime_stats": {"WAN": {"latency_average": 7.5}}}}
        ]}),
    );

    // Snapshot 3: empty surfaces (`{"data": []}`).
    let mut r3 = Map::new();
    for surface in [
        "report_hourly_ap",
        "report_hourly_user",
        "stat_sta",
        "stat_device",
        "stat_health",
    ] {
        r3.insert(surface.to_string(), json!({"data": []}));
    }

    // Snapshot 4: missing surfaces with failed fetches recorded in reachability matrix.
    let r4 = Map::new();
    let failed_fetches: Vec<FetchRecord> = [
        "report_hourly_ap",
        "report_hourly_user",
        "stat_sta",
        "stat_device",
        "stat_health",
    ]
    .into_iter()
    .map(|ep| FetchRecord {
        endpoint: ep.to_string(),
        method: "GET".to_string(),
        path: format!("api/s/default/{ep}"),
        outcome: FetchOutcome::Failed {
            error: "timeout".to_string(),
        },
        latency_ms: Some(100),
        fetched_at_ms: Some(13 * H),
    })
    .collect();

    // Snapshot 5: missing surfaces with no failure record (`no_surface`).
    let r5 = Map::new();

    // Snapshot 6: clockless snapshot with sampled rows (unparsable for sampled specs).
    let mut r6 = Map::new();
    r6.insert(
        "stat_sta".to_string(),
        json!({"data": [{"mac": CLIENT, "rx_rate": 54000.0, "signal": -61.0, "ap_mac": AP}]}),
    );
    r6.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": AP, "system-stats": {"cpu": "9.0"}, "radio_table_stats": [{"name": "wifi0", "tx_retries_pct": 15.0, "cu_total": 20, "cu_self_rx": 10, "cu_self_tx": 5}]}]}),
    );
    r6.insert(
        "stat_health".to_string(),
        json!({"data": [{"subsystem": "www", "latency": 2.0}]}),
    );

    let inputs = [
        SeriesInput {
            frame: None,
            stamp: "s1",
            integrity_hash: Some("hash1"),
            collected_at_ms: Some(11 * H + 30 * 60_000),
            responses: &r1,
            fetches: &[],
        },
        SeriesInput {
            frame: None,
            stamp: "s2",
            integrity_hash: Some("hash2"),
            collected_at_ms: Some(14 * H),
            responses: &r2,
            fetches: &[],
        },
        SeriesInput {
            frame: None,
            stamp: "s3",
            integrity_hash: Some("hash3"),
            collected_at_ms: Some(15 * H),
            responses: &r3,
            fetches: &[],
        },
        SeriesInput {
            frame: None,
            stamp: "s4",
            integrity_hash: Some("hash4"),
            collected_at_ms: Some(16 * H),
            responses: &r4,
            fetches: &failed_fetches,
        },
        SeriesInput {
            frame: None,
            stamp: "s5",
            integrity_hash: Some("hash5"),
            collected_at_ms: Some(17 * H),
            responses: &r5,
            fetches: &[],
        },
        SeriesInput {
            frame: None,
            stamp: "s6",
            integrity_hash: Some("hash6"),
            collected_at_ms: None,
            responses: &r6,
            fetches: &[],
        },
    ];

    let specs = [
        &RETRY_SPEC,
        &SIGNAL_SPEC,
        &RATE_SPEC,
        &AP_SIGNAL_SPEC,
        &CLIENT_TX_RETRY_SPEC,
        &RADIO_TX_RETRY_SPEC,
        &RADIO_AIRTIME_NOT_SELF_SPEC,
        &CPU_SPEC,
        &UPLINK_SPEED_SPEC,
        &WAN_LATENCY_SPEC,
    ];
    assert_eq!(
        specs.len(),
        all_specs().len(),
        "test must cover every registered MetricSpec"
    );

    for spec in specs {
        let index = SeriesIndex::new(&inputs, spec);
        let subjects = index.subjects();
        assert!(
            !subjects.is_empty(),
            "test fixture had no subjects for {}",
            spec.name
        );
        for subject in subjects
            .into_iter()
            .chain(std::iter::once("ff:ff:ff:ff:ff:ff"))
        {
            let expected = build_from(&inputs, subject, spec);
            let actual = index.build(subject);
            assert_eq!(
                serde_json::to_value(&actual).unwrap(),
                serde_json::to_value(&expected).unwrap(),
                "SeriesIndex::build diverged from build_from for {} / {}",
                spec.name,
                subject
            );
            assert_eq!(actual.unit, expected.unit);
            assert_eq!(actual.metric_meaning, expected.metric_meaning);
            assert_eq!(actual.notes, expected.notes);
            assert_eq!(
                actual
                    .points
                    .iter()
                    .map(|p| p.window_secs)
                    .collect::<Vec<_>>(),
                expected
                    .points
                    .iter()
                    .map(|p| p.window_secs)
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[test]
fn uplink_speed_spec_gates_on_wire_up_and_positive_speed() {
    use uniscope::series::{SeriesInput, UPLINK_SPEED_SPEC, build_from};

    let make = |uplink: Value| {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": AP, "uplink": uplink}]}),
        );
        m
    };

    let samples = [
        // Down link reporting placeholder 10 Mbps -> None.
        make(json!({"type": "wire", "up": false, "speed": 10})),
        // Missing `up` -> None (strict gate; raw.json carries `uplink.up: true`).
        make(json!({"type": "wire", "speed": 1000})),
        // Impossible up: true with speed: 0 -> None.
        make(json!({"type": "wire", "up": true, "speed": 0})),
        // Wireless uplink -> None.
        make(json!({"type": "wireless", "up": true, "speed": 1000})),
        // Active wired link -> Some(1000.0).
        make(json!({"type": "wire", "up": true, "speed": 1000})),
    ];
    let inputs: Vec<_> = samples
        .iter()
        .enumerate()
        .map(|(i, r)| SeriesInput {
            frame: None,
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some((10 + i as u64) * H),
            responses: r,
            fetches: &[],
        })
        .collect();
    let s = build_from(&inputs, AP, &UPLINK_SPEED_SPEC);
    let values: Vec<Option<f64>> = s.points.iter().map(|p| p.value).collect();
    assert_eq!(values, vec![None, None, None, None, Some(1000.0)]);
}

#[test]
fn client_tx_retry_spec_gates_wired_rejects_non_finite_and_matches_index() {
    use uniscope::series::{
        CLIENT_TX_RETRY_SPEC, METRIC_CLIENT_TX_RETRY, SeriesIndex, SeriesInput, build_from,
    };

    let make = |row: Value| {
        let mut m = Map::new();
        m.insert("stat_sta".to_string(), json!({"data": [row]}));
        m
    };

    let samples = [
        // Wired client with a numeric retry field -> must yield None (absent, not 0).
        make(json!({"mac": CLIENT, "is_wired": true, "wifi_tx_retries_percentage": 4.2})),
        // Wireless client with non-finite string values -> rejected as None.
        make(json!({"mac": CLIENT, "is_wired": false, "wifi_tx_retries_percentage": "NaN"})),
        make(json!({"mac": CLIENT, "is_wired": false, "wifi_tx_retries_percentage": "Infinity"})),
        make(json!({"mac": CLIENT, "is_wired": false, "wifi_tx_retries_percentage": "-Infinity"})),
        // Wireless client with absent retry field -> None.
        make(json!({"mac": CLIENT, "is_wired": false})),
        // Wireless client with explicit 0.0 -> Some(0.0) (0 is a measurement, not absence).
        make(json!({"mac": CLIENT, "is_wired": false, "wifi_tx_retries_percentage": 0.0})),
        // Non-wired (is_wired absent) with finite retry percentage -> Some(14.75).
        make(json!({"mac": CLIENT, "wifi_tx_retries_percentage": 14.75})),
    ];
    let inputs: Vec<_> = samples
        .iter()
        .enumerate()
        .map(|(i, r)| SeriesInput {
            frame: None,
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some((10 + i as u64) * H),
            responses: r,
            fetches: &[],
        })
        .collect();

    let s = build_from(&inputs, CLIENT, &CLIENT_TX_RETRY_SPEC);
    assert_eq!(s.metric, METRIC_CLIENT_TX_RETRY);
    assert_eq!(s.unit, "%");
    let values: Vec<Option<f64>> = s.points.iter().map(|p| p.value).collect();
    assert_eq!(
        values,
        vec![None, None, None, None, None, Some(0.0), Some(14.75)]
    );

    let index = SeriesIndex::new(&inputs, &CLIENT_TX_RETRY_SPEC);
    assert_eq!(index.subjects(), vec![CLIENT]);
    assert_eq!(
        serde_json::to_value(index.build(CLIENT)).unwrap(),
        serde_json::to_value(&s).unwrap()
    );
}

#[test]
fn wan_latency_spec_reads_www_and_wan_with_extra_fallback_and_matches_index() {
    use uniscope::series::{
        METRIC_WAN_LATENCY, SeriesIndex, SeriesInput, WAN_LATENCY_SPEC, build_from,
    };

    let make = |rows: Value| {
        let mut m = Map::new();
        m.insert("stat_health".to_string(), json!({"data": rows}));
        m
    };

    let samples = [
        // Snapshot 0: top-level www.latency and top-level wan.uptime_stats.WAN.latency_average.
        make(json!([
            {"subsystem": "www", "latency": 12.5},
            {"subsystem": "wan", "uptime_stats": {"WAN": {"latency_average": 9.0}}},
            {"subsystem": "wlan", "status": "ok"}
        ])),
        // Snapshot 1: committed fixture shape where fields sit inside `extra`.
        make(json!([
            {"subsystem": "www", "latency": null, "extra": {"latency": 15.0}},
            {"subsystem": "wan", "extra": {"uptime_stats": {"WAN": {"latency_average": 11.25}}}},
            {"subsystem": "wlan", "status": "ok"}
        ])),
        // Snapshot 2: absent / non-finite fields -> None (never 0).
        make(json!([
            {"subsystem": "www", "latency": "NaN"},
            {"subsystem": "wan", "uptime_stats": {"WAN": {}}},
            {"subsystem": "wlan", "latency": 99.0}
        ])),
    ];
    let inputs: Vec<_> = samples
        .iter()
        .enumerate()
        .map(|(i, r)| SeriesInput {
            frame: None,
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some((10 + i as u64) * H),
            responses: r,
            fetches: &[],
        })
        .collect();

    let www = build_from(&inputs, "www", &WAN_LATENCY_SPEC);
    assert_eq!(www.metric, METRIC_WAN_LATENCY);
    assert_eq!(www.unit, " ms");
    assert_eq!(
        www.points.iter().map(|p| p.value).collect::<Vec<_>>(),
        vec![Some(12.5), Some(15.0), None]
    );

    let wan = build_from(&inputs, "wan", &WAN_LATENCY_SPEC);
    assert_eq!(
        wan.points.iter().map(|p| p.value).collect::<Vec<_>>(),
        vec![None, None, None],
        "wan.latency_ms reads www.latency only; 86,400s uptime_stats.WAN.latency_average is excluded"
    );

    let wlan = build_from(&inputs, "wlan", &WAN_LATENCY_SPEC);
    assert_eq!(
        wlan.points.iter().map(|p| p.value).collect::<Vec<_>>(),
        vec![None, None, None]
    );

    let index = SeriesIndex::new(&inputs, &WAN_LATENCY_SPEC);
    assert_eq!(index.subjects(), vec!["wan", "wlan", "www"]);
    for sub in ["wan", "wlan", "www", "vpn"] {
        assert_eq!(
            serde_json::to_value(index.build(sub)).unwrap(),
            serde_json::to_value(build_from(&inputs, sub, &WAN_LATENCY_SPEC)).unwrap(),
            "SeriesIndex diverged for subsystem {sub}"
        );
    }
}

#[test]
fn series_cli_and_human_renderer_sanitize_terminal_controls_while_json_stays_raw() {
    use uniscope::log::{ControllerInfo, Snapshot, SnapshotStore};
    use uniscope::ruleset::Ruleset;

    let dir = common::unique_scratch("series-terminal-sanitize");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let rules = Ruleset::embedded().unwrap();

    let hostile_name = "bad\x1b[31m\r\u{202e}evil\u{0085}";
    let hostile_obs = "02:00:00:00:00:01\x1b]0;pwn\x07";
    let clean_name = "Living Room AP";
    let mac_hostile = "aa:bb:cc:dd:ee:11";
    let mac_clean = "aa:bb:cc:dd:ee:22";

    let mut responses = Map::new();
    responses.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": mac_hostile, "hostname": hostile_name, "signal": -65.0, "ap_mac": hostile_obs},
            {"mac": mac_clean, "hostname": clean_name, "signal": -55.0, "ap_mac": "02:00:00:00:00:02"}
        ]}),
    );
    let projection = uniscope::log::config_projection(&responses, &rules);
    let snap = Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".to_string(),
        controller: ControllerInfo {
            base_url: "https://example.invalid".to_string(),
            site_internal_name: "default".to_string(),
            version: None,
        },
        collected_at_ms: Some(1_788_000_000_000),
        duration_ms: 1,
        fetches: vec![],
        drift_hash: uniscope::log::drift_hash(&projection),
        drift_basis: uniscope::log::drift_basis(&rules),
        responses,
    };
    store.append(&snap, &rules).unwrap();

    // 1. Subject listing path (`series --metric client.ap_signal_dbm` without `--subject`).
    let list_out = common::uniscope()
        .args([
            "series",
            "--data-dir",
            dir.to_str().unwrap(),
            "--metric",
            "client.ap_signal_dbm",
        ])
        .output()
        .expect("binary runs");
    assert_eq!(list_out.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(
        !list_stdout.contains('\x1b')
            && !list_stdout.contains('\r')
            && !list_stdout.contains('\u{202e}')
            && !list_stdout.contains('\u{0085}'),
        "hostile control/bidi bytes leaked into subject listing: {list_stdout:?}"
    );
    assert!(
        list_stdout.contains("\\x1b") && list_stdout.contains("\\u{202e}"),
        "expected escaped representations in subject listing: {list_stdout:?}"
    );
    assert!(
        list_stdout.contains(clean_name),
        "printable control name must survive unchanged: {list_stdout:?}"
    );

    // 2. Human series rendering path (observer carries OSC ESC + BEL).
    let human_out = common::uniscope()
        .args([
            "series",
            "--data-dir",
            dir.to_str().unwrap(),
            "--metric",
            "client.ap_signal_dbm",
            "--subject",
            mac_hostile,
        ])
        .output()
        .expect("binary runs");
    assert_eq!(human_out.status.code(), Some(0));
    let human_stdout = String::from_utf8_lossy(&human_out.stdout);
    assert!(
        !human_stdout.contains('\x1b') && !human_stdout.contains('\x07'),
        "hostile observer escape leaked into series human output: {human_stdout:?}"
    );
    assert!(
        human_stdout.contains("\\x1b"),
        "expected escaped observer in series human output: {human_stdout:?}"
    );

    // 3. JSON path preserves lossless raw observer value.
    let json_out = common::uniscope()
        .args([
            "series",
            "--data-dir",
            dir.to_str().unwrap(),
            "--metric",
            "client.ap_signal_dbm",
            "--subject",
            mac_hostile,
            "--json",
        ])
        .output()
        .expect("binary runs");
    assert_eq!(json_out.status.code(), Some(0));
    let parsed: Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert_eq!(parsed["points"][0]["observer"].as_str(), Some(hostile_obs));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn series_cli_distinguishes_instant_vs_bucket_refusals_and_honors_config_path() {
    let dir = common::unique_scratch("series-instant-diag-cfg");
    let store_a = uniscope::log::SnapshotStore::open(&dir, "site-a").unwrap();
    let store_b = uniscope::log::SnapshotStore::open(&dir, "site-b").unwrap();
    let rs = Ruleset::embedded().unwrap();

    // site-a has hourly AP buckets ONLY (no stat_health / stat_device).
    let (_, s_a) = snap("a", json!([bucket(14 * H, 1.0, 10.0)]));
    store_a.append(&s_a, &rs).unwrap();

    // site-b has stat_health (`www` latency) so `wan.latency_ms` has subject `www`.
    let mut responses_b = serde_json::Map::new();
    responses_b.insert(
        "stat_health".to_string(),
        json!({"data": [{"subsystem": "www", "status": "ok", "latency": 12.5}]}),
    );
    let proj_b = uniscope::log::config_projection(&responses_b, &rs);
    let s_b = uniscope::log::Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".to_string(),
        controller: uniscope::log::ControllerInfo {
            base_url: "https://example.invalid".to_string(),
            site_internal_name: "site-b".to_string(),
            version: None,
        },
        collected_at_ms: Some(15 * H),
        duration_ms: 1,
        drift_hash: uniscope::log::drift_hash(&proj_b),
        drift_basis: uniscope::log::drift_basis(&rs),
        fetches: vec![],
        responses: responses_b,
    };
    store_b.append(&s_b, &rs).unwrap();

    // 1. Instant metric with absent surface must say "per-snapshot samples" and name `stat_health`,
    //    never "hourly buckets".
    let out_absent = common::uniscope()
        .args([
            "series",
            "--data-dir",
            dir.to_str().unwrap(),
            "--site",
            "site-a",
            "--metric",
            "wan.latency_ms",
        ])
        .output()
        .expect("runs");
    assert_eq!(out_absent.status.code(), Some(2));
    let err_absent = String::from_utf8_lossy(&out_absent.stderr);
    assert!(
        err_absent.contains("per-snapshot samples")
            && err_absent.contains("stat_health")
            && !err_absent.contains("hourly buckets"),
        "instant metric mislabeled as hourly buckets: {err_absent}"
    );

    // 2. `--config <PATH>` resolves `[controller].site = "site-b"`, and unknown subject on an
    //    instant metric also says "per-snapshot samples" (not "hourly buckets").
    let cfg_path = dir.join("overlay.toml");
    std::fs::write(&cfg_path, "[controller]\nsite = \"site-b\"\n").unwrap();

    let out_bad_subj = common::uniscope()
        .args([
            "series",
            "--data-dir",
            dir.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--metric",
            "wan.latency_ms",
            "--subject",
            "bogus-sub",
        ])
        .output()
        .expect("runs");
    assert_eq!(out_bad_subj.status.code(), Some(2));
    let err_bad_subj = String::from_utf8_lossy(&out_bad_subj.stderr);
    assert!(
        err_bad_subj.contains("per-snapshot samples")
            && err_bad_subj.contains("www")
            && !err_bad_subj.contains("hourly buckets"),
        "instant subject refusal mislabeled as hourly buckets: {err_bad_subj}"
    );

    // Positive control via `--config`: `www` succeeds on `site-b` without `--site`.
    let out_ok = common::uniscope()
        .args([
            "series",
            "--data-dir",
            dir.to_str().unwrap(),
            "--config",
            cfg_path.to_str().unwrap(),
            "--metric",
            "wan.latency_ms",
            "--subject",
            "www",
            "--json",
        ])
        .output()
        .expect("runs");
    assert_eq!(
        out_ok.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out_ok.stderr)
    );
    let parsed: Value = serde_json::from_slice(&out_ok.stdout).unwrap();
    assert_eq!(parsed["metric"], "wan.latency_ms");
    assert_eq!(parsed["points"].as_array().unwrap().len(), 1);

    // `--list-metrics --config` conflicts and exits 2 with empty stdout.
    let out_conflict = common::uniscope()
        .args([
            "series",
            "--list-metrics",
            "--config",
            cfg_path.to_str().unwrap(),
        ])
        .output()
        .expect("runs");
    assert_eq!(out_conflict.status.code(), Some(2));
    assert!(out_conflict.stdout.is_empty());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn series_human_wraps_prose_to_100_cols_and_aligns_variable_width_window_brackets() {
    // Build a vendor-bucketed series where point 0 is settled (`[60m bucket]`) and
    // point 1 is partial (`[60m bucket, only 30m seen]`) so bracket widths differ.
    let s = build(vec![snap_at(
        "2026-09-01T15-30-00Z",
        json!([bucket(14 * H, 1.0, 10.0), bucket(15 * H, 2.0, 10.0)]),
        Some(15 * H + 30 * 60 * 1000),
    )]);
    let human = uniscope::series::render_human(&s);
    let point_lines: Vec<&str> = human
        .lines()
        .filter(|l| l.starts_with("  1970-01-01T"))
        .collect();
    assert_eq!(point_lines.len(), 2, "{human}");
    let from_col_0 = point_lines[0].find("from ").unwrap();
    let from_col_1 = point_lines[1].find("from ").unwrap();
    assert_eq!(
        from_col_0, from_col_1,
        "`from <vantage>` column failed to align across settled vs partial buckets:\n{human}"
    );

    // Every non-point prose/note line must wrap within <= 100 chars.
    for line in human.lines().filter(|l| !l.starts_with("  1970-01-01T")) {
        assert!(
            line.chars().count() <= 100,
            "series prose/note line exceeded 100 cols ({}): {line:?}",
            line.chars().count()
        );
    }
}

#[test]
fn radio_retry_and_airtime_not_self_specs_i6a_non_finite_and_summary_quantiles() {
    let dir = common::unique_scratch("series-radio-specs");
    let store = uniscope::log::SnapshotStore::open(&dir, "default").unwrap();
    let rs = Ruleset::embedded().unwrap();

    let ap_mac = "02:00:00:00:01:e8";
    let sw_mac = "02:00:00:00:09:99";
    for (idx, retry_w0, cu_tot, cu_rx, cu_tx) in [
        (0u64, json!(10.0), json!(30), json!(20), json!(4)), // airtime = 6.0
        (1, json!(20.0), json!(10), json!(6), json!(5)),     // I6a negative (-1) -> absent!
        (2, json!("NaN"), json!(25), json!(10), json!(null)), // missing tx + NaN retry -> absent!
        (3, json!(30.0), json!(40), json!(20), json!(5)),    // airtime = 15.0
        (4, json!(40.0), json!(50), json!(20), json!(5)),    // airtime = 25.0
    ] {
        let mut responses = serde_json::Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"data": [
                {
                    "mac": ap_mac,
                    "name": "AC Mesh",
                    "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6}],
                    "radio_table_stats": [
                        {
                            "name": "wifi0",
                            "radio": "ng",
                            "tx_retries_pct": retry_w0,
                            "cu_total": cu_tot,
                            "cu_self_rx": cu_rx,
                            "cu_self_tx": cu_tx
                        }
                    ]
                },
                {
                    "mac": sw_mac,
                    "name": "Core Switch"
                    // No radio_table_stats -> must NOT appear in radio.* subjects
                }
            ]}),
        );
        let proj = uniscope::log::config_projection(&responses, &rs);
        let snap = uniscope::log::Snapshot {
            schema: uniscope::log::SCHEMA,
            collector: "test".to_string(),
            controller: uniscope::log::ControllerInfo {
                base_url: "https://example.invalid".to_string(),
                site_internal_name: "default".to_string(),
                version: None,
            },
            collected_at_ms: Some((10 + idx) * H),
            duration_ms: 1,
            drift_hash: uniscope::log::drift_hash(&proj),
            drift_basis: uniscope::log::drift_basis(&rs),
            fetches: vec![],
            responses,
        };
        store.append(&snap, &rs).unwrap();
    }

    // 1. Summary table prints exact USABLE=4 (NaN excluded, never 0.0), Q25, MEDIAN, Q75, P90, IQR,
    //    excludes switches, and labels AC Mesh (ng).
    //    Usable retry values: [10.0, 20.0, 30.0, 40.0] -> q25=17.50%, median=25.00%, q75=32.50%, p90=37.00%, iqr=15.00%.
    let (code, stdout, stderr) = run_series_cli(&dir, &["--metric", "radio.tx_retry_pct"]);
    assert_eq!(code, 0, "{stderr}");
    assert!(
        stdout.contains("SUBJECT")
            && stdout.contains("Q25")
            && stdout.contains("MEDIAN")
            && stdout.contains("Q75")
            && stdout.contains("P90")
            && stdout.contains("IQR"),
        "missing quantile headers in summary table:\n{stdout}"
    );
    assert!(stdout.contains("02:00:00:00:01:e8:wifi0"), "{stdout}");
    assert!(stdout.contains("AC Mesh (ng)"), "{stdout}");
    assert!(
        stdout.contains(" 4 ")
            && stdout.contains("17.50%")
            && stdout.contains("25.00%")
            && stdout.contains("32.50%")
            && stdout.contains("37.00%")
            && stdout.contains("15.00%"),
        "summary table quantiles or NaN exclusion wrong:\n{stdout}"
    );
    assert!(
        !stdout.contains(sw_mac),
        "switch without radios leaked into radio.tx_retry_pct subjects:\n{stdout}"
    );

    // 1b. JSON check on `radio.tx_retry_pct` confirms NaN point is null (never coerced to 0.0).
    let (code_ret, out_ret, err_ret) = run_series_cli(
        &dir,
        &[
            "--metric",
            "radio.tx_retry_pct",
            "--subject",
            "02:00:00:00:01:e8:wifi0",
            "--json",
        ],
    );
    assert_eq!(code_ret, 0, "{err_ret}");
    let parsed_ret: Value = serde_json::from_str(&out_ret).unwrap();
    let pts_ret = parsed_ret["points"].as_array().unwrap();
    assert_eq!(pts_ret.len(), 5);
    assert!(
        pts_ret[2]["value"].is_null(),
        "NaN tx_retries_pct coerced instead of None: {pts_ret:?}"
    );
    assert_eq!(parsed_ret["summary"]["usable_points"].as_u64(), Some(4));
    assert_eq!(parsed_ret["summary"]["p10"].as_f64(), Some(13.0));
    assert_eq!(parsed_ret["summary"]["p90"].as_f64(), Some(37.0));

    // 1c. Legacy BaselineDispersion without p10/p90 deserializes cleanly with None.
    let legacy_bd: uniscope::attribute::BaselineDispersion = serde_json::from_str(
        r#"{"samples":10,"min":1.0,"q25":2.0,"median":3.0,"q75":4.0,"max":5.0,"iqr":2.0}"#,
    )
    .expect("legacy BaselineDispersion without p10/p90 must deserialize");
    assert!(legacy_bd.p10.is_none() && legacy_bd.p90.is_none());

    // 2. I6a & missing-term discipline on `radio.airtime_not_self_pct`:
    //    5 snapshots -> 3 usable values [6.0, 15.0, 25.0]; negative (-1) and null tx are None (never 0.0).
    let (code_air, out_air, err_air) = run_series_cli(
        &dir,
        &[
            "--metric",
            "radio.airtime_not_self_pct",
            "--subject",
            "02:00:00:00:01:e8:wifi0",
            "--json",
        ],
    );
    assert_eq!(code_air, 0, "{err_air}");
    let parsed: Value = serde_json::from_str(&out_air).unwrap();
    let pts = parsed["points"].as_array().unwrap();
    assert_eq!(pts.len(), 5);
    assert_eq!(pts[0]["value"].as_f64(), Some(6.0));
    assert!(
        pts[1]["value"].is_null(),
        "I6a negative residual clamped instead of None: {pts:?}"
    );
    assert!(
        pts[2]["value"].is_null(),
        "missing cu_self_tx coerced instead of None: {pts:?}"
    );
    assert_eq!(pts[3]["value"].as_f64(), Some(15.0));
    assert_eq!(pts[4]["value"].as_f64(), Some(25.0));
    assert_eq!(parsed["summary"]["usable_points"].as_u64(), Some(3));
    assert_eq!(parsed["summary"]["median"].as_f64(), Some(15.0));
    assert!(parsed["summary"]["p10"].as_f64().is_some());
    assert!(parsed["summary"]["p90"].as_f64().is_some());

    // 3. `predict --dry-run` works directly against `radio.tx_retry_pct` + `radio_table[wifi0].channel`
    //    and prints p10 / p90 in the baseline line.
    let pred_out = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--data-dir",
            dir.to_str().unwrap(),
            "--hypothesis",
            "Move AC Mesh ng ch 6 -> 1",
            "--claim-surface",
            "stat_device",
            "--claim-entity",
            ap_mac,
            "--claim-path",
            "radio_table[wifi0].channel",
            "--expect-metric",
            "radio.tx_retry_pct",
            "--expect-subject",
            "02:00:00:00:01:e8:wifi0",
            "--expect-stat",
            "p90",
            "--expect-below",
            "25",
            "--expect-min-samples",
            "3",
            "--by",
            "24h",
        ])
        .output()
        .expect("predict runs");
    assert_eq!(
        pred_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&pred_out.stderr)
    );
    let pred_stdout = String::from_utf8_lossy(&pred_out.stdout);
    assert!(
        pred_stdout.contains("p10 ") && pred_stdout.contains("p90 "),
        "predict baseline missing p10/p90:\n{pred_stdout}"
    );

    std::fs::remove_dir_all(&dir).ok();
}
