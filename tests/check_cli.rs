//! Exit-code and JSON-spelling contract for the `check` verb, exercised
//! against the REAL BINARY (CARGO_BIN_EXE) over stores built with the public
//! API — no mocks between the contract and what ships.
//!
//! Contract (main.rs run_check doc): 0 = ran, nothing at Warn+;
//! 1 = at least one Warn+ finding; 2 = could not run. Indeterminate results
//! do not affect the exit code — honesty is not alarm.

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use uniscope::log::{
    ControllerInfo, SCHEMA, Snapshot, SnapshotStore, config_projection, drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;

mod common;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn store_snapshot(root: &Path, site: &str, stat_device: Value) {
    store_snapshot_with(root, site, stat_device, None)
}

/// A prediction about a metric with no data anywhere could never be graded, so
/// `predict` refuses it — which means any fixture exercising `predict` needs the
/// metric's own surface as well as the device surface.
fn store_snapshot_with(root: &Path, site: &str, stat_device: Value, hourly_ap: Option<Value>) {
    store_snapshot_at(root, site, stat_device, hourly_ap, 1_787_972_412_000);
}

fn store_snapshot_at(
    root: &Path,
    site: &str,
    stat_device: Value,
    hourly_ap: Option<Value>,
    at_ms: u64,
) {
    store_snapshot_with_clock(root, site, stat_device, hourly_ap, Some(at_ms));
}

fn store_snapshot_with_clock(
    root: &Path,
    site: &str,
    stat_device: Value,
    hourly_ap: Option<Value>,
    at_ms: Option<u64>,
) {
    let mut responses = Map::new();
    responses.insert("stat_device".to_string(), stat_device);
    if let Some(h) = hourly_ap {
        responses.insert("report_hourly_ap".to_string(), h);
    }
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
        collected_at_ms: at_ms,
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(&rs),
        withheld: std::collections::BTreeMap::new(),
        // A COMPLETE reachability matrix. Without one,
        // `governance.collector_behind_binary` correctly reads the snapshot as
        // written by a collector that knew none of the planned surfaces, and the
        // exit-code tests below would be asserting "exit 0" over a snapshot with
        // a real defect.
        fetches: uniscope::collect::snapshot_plan(Some(0))
            .into_iter()
            .map(|(e, _)| uniscope::log::FetchRecord {
                endpoint: e.name().to_string(),
                method: "GET".to_string(),
                path: format!("api/s/{site}/{}", e.name()),
                outcome: uniscope::log::FetchOutcome::Ok {
                    envelope: "v1_meta_data".to_string(),
                    rows: Some(1),
                },
                latency_ms: Some(1),
                fetched_at_ms: at_ms,
            })
            .collect(),
        responses,
    };
    SnapshotStore::open(root, site)
        .unwrap()
        .append(&snapshot, &rs)
        .unwrap();
}

fn run_check(root: &Path, extra: &[&str]) -> (Option<i32>, String, String) {
    let out = common::uniscope()
        .arg("check")
        .arg("--data-dir")
        .arg(root)
        .args(extra)
        .output()
        .expect("binary runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn help_explains_that_exit_one_is_report_content() {
    let output = common::uniscope()
        .args(["check", "--help"])
        .output()
        .expect("binary runs");
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    for expected in [
        "0  ran; no finding reached warn",
        "1  ran; at least one finding reached warn",
        "REPORT, not a failure",
        "2  could not run",
    ] {
        assert!(help.contains(expected), "missing {expected:?}: {help}");
    }
}

#[test]
fn exit_zero_when_nothing_reaches_warn() {
    // One never-pinned radio: an Info finding, exit 0.
    let dir = scratch("info");
    store_snapshot(
        &dir,
        "default",
        json!({"data": [{
            "mac": "02:00:00:00:00:20",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": "auto"}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let (code, stdout, _) = run_check(&dir, &[]);
    assert_eq!(code, Some(0));
    assert!(stdout.contains("governance.channel_auto"));
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn exit_one_on_warn_and_json_carries_anchor_and_spellings() {
    let dir = scratch("warn");
    store_snapshot(
        &dir,
        "default",
        json!({"data": [{
            "mac": "02:00:00:00:00:21", "name": "attic",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 100}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36}]
        }]}),
    );
    let (code, stdout, _) = run_check(&dir, &["--json"]);
    assert_eq!(code, Some(1), "Warn+ must exit 1");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON contract");
    // Spelling pins: these are parsed by scripts; changing any is a schema bump.
    assert_eq!(report["schema"], 2);
    assert_eq!(report["findings"][0]["severity"], "warn");
    assert_eq!(report["findings"][0]["sle"], "governance");
    assert_eq!(report["findings"][0]["subject"]["kind"], "radio");
    assert_eq!(report["findings"][0]["confidence"], "high");
    // The anchor: findings say "at snapshot time"; the report says WHICH.
    assert!(report["snapshot"]["stamp"].is_string());
    assert!(report["snapshot"]["integrity_hash"].is_string());
    assert_eq!(report["snapshot"]["site"], "default");
    assert_eq!(report["snapshot"]["collected_at_ms"], 1_787_972_412_000_u64);

    // Corpus metrology belongs in the machine contract too. One snapshot has
    // zero intervals; duration summaries stay null/empty rather than becoming 0ms.
    let corpus = &report["corpus"];
    assert_eq!(corpus["readable_snapshots"], 1);
    assert_eq!(corpus["unreadable_snapshots"], 0);
    assert_eq!(corpus["clocked_snapshots"], 1);
    assert_eq!(corpus["first_clock_ms"], 1_787_972_412_000_u64);
    assert_eq!(corpus["last_clock_ms"], 1_787_972_412_000_u64);
    assert_eq!(corpus["intervals"], 0);
    assert!(corpus["median_interval_ms"].is_null());
    assert_eq!(corpus["longest_intervals"].as_array().unwrap().len(), 0);
    assert!(corpus["longest_unshown_interval_ms"].is_null());
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn corpus_names_clockless_and_unreadable_snapshots_in_both_modes() {
    let clockless = scratch("corpus-clockless");
    store_snapshot_with_clock(&clockless, "default", json!({"data": []}), None, None);
    let (code, stdout, stderr) = run_check(&clockless, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let corpus = &report["corpus"];
    assert_eq!(corpus["readable_snapshots"], 1);
    assert_eq!(corpus["clocked_snapshots"], 0);
    assert!(corpus["first_clock_ms"].is_null());
    assert!(corpus["last_clock_ms"].is_null());
    assert!(corpus["intervals"].is_null());
    assert!(corpus["median_interval_ms"].is_null());
    assert!(corpus["longest_intervals"].is_null());
    let (_, human, _) = run_check(&clockless, &[]);
    assert!(human.contains("only 0 carried a clock"), "{human}");

    let damaged = scratch("corpus-unreadable");
    store_snapshot_at(
        &damaged,
        "default",
        json!({"data": []}),
        None,
        1_787_972_412_000,
    );
    store_snapshot_at(
        &damaged,
        "default",
        json!({"data": []}),
        None,
        1_787_976_012_000,
    );
    let store = SnapshotStore::open(&damaged, "default").unwrap();
    let listing = store.list().unwrap();
    let unreadable_latest = listing.snapshots.last().unwrap();
    let unreadable_stamp = unreadable_latest.stamp.clone();
    fs::write(&unreadable_latest.path, b"{}").unwrap();

    let (code, stdout, stderr) = run_check(&damaged, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["corpus"]["readable_snapshots"], 1);
    assert_eq!(report["corpus"]["unreadable_snapshots"], 1);
    assert_ne!(report["snapshot"]["stamp"], unreadable_stamp);
    assert_eq!(
        report["snapshot"]["stamp"],
        report["corpus"]["last_snapshot_stamp"]
    );
    assert!(report["corpus"]["intervals"].is_null());
    assert!(report["corpus"]["median_interval_ms"].is_null());
    assert!(report["corpus"]["longest_intervals"].is_null());
    assert!(
        report["indeterminate"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["reason"].as_str().is_some_and(|reason| {
                reason.contains("snapshot in this log could not be read")
            })),
        "the unreadable artifact vanished from findings: {report:#}"
    );
    let (_, human, _) = run_check(&damaged, &[]);
    assert!(
        human.contains("1 unreadable snapshot(s) excluded"),
        "{human}"
    );

    fs::remove_dir_all(&clockless).ok();
    fs::remove_dir_all(&damaged).ok();
}

#[test]
fn corpus_orders_same_second_artifacts_by_their_authoritative_clock() {
    let root = scratch("corpus-same-second");
    let base = 1_787_972_412_000u64;
    for offset in 0..10 {
        store_snapshot_at(&root, "default", json!({"data": []}), None, base + offset);
    }
    let store = SnapshotStore::open(&root, "default").unwrap();
    let listed_times: Vec<_> = store
        .list()
        .unwrap()
        .snapshots
        .iter()
        .map(|reference| store.load(reference).unwrap().collected_at_ms.unwrap())
        .collect();
    assert!(
        listed_times.windows(2).any(|window| window[0] > window[1]),
        "negative control failed: hash-ordered fixture happened to be chronological"
    );

    let (code, stdout, stderr) = run_check(&root, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let corpus = &report["corpus"];
    assert_eq!(corpus["first_clock_ms"], base);
    assert_eq!(corpus["last_clock_ms"], base + 9);
    assert_eq!(report["snapshot"]["collected_at_ms"], base + 9);
    assert_eq!(corpus["median_interval_ms"], 1);
    assert_eq!(
        corpus["first_snapshot_stamp"],
        corpus["last_snapshot_stamp"]
    );
    let (_, human, _) = run_check(&root, &[]);
    assert!(
        human.contains("<1m (1s)"),
        "sub-minute intervals became 0m: {human}"
    );

    fs::remove_dir_all(&root).ok();
}

#[test]
fn corpus_median_averages_the_middle_pair_for_even_interval_counts() {
    let root = scratch("corpus-even-median");
    let dev = json!({"data": []});
    let mut at = 1_787_972_412_000u64;
    store_snapshot_at(&root, "default", dev.clone(), None, at);
    for duration in [3_600_000u64, 7_300_000, 20_000_000, 42_000_000] {
        at += duration;
        store_snapshot_at(&root, "default", dev.clone(), None, at);
    }

    let (code, stdout, stderr) = run_check(&root, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["corpus"]["intervals"], 4);
    assert_eq!(report["corpus"]["median_interval_ms"], 13_650_000);

    fs::remove_dir_all(&root).ok();
}

#[test]
fn indeterminate_alone_exits_zero_and_exit_two_when_it_cannot_run() {
    // Indeterminate is honesty, not alarm: stats-only radio → refusals only.
    let dir = scratch("indet");
    store_snapshot(
        &dir,
        "default",
        json!({"data": [{
            "mac": "02:00:00:00:00:22",
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let (code, stdout, _) = run_check(&dir, &[]);
    assert_eq!(code, Some(0), "indeterminate must not page anyone");
    assert!(stdout.contains("INDET"));
    assert!(
        stdout.contains("usable input each needs was absent or insufficient")
            && !stdout.contains("the surface each needs was absent"),
        "the not-evaluated footer invented one absence cause: {stdout}"
    );
    let skipped = stdout
        .lines()
        .find(|line| line.starts_with("not evaluated on this log"))
        .expect("fixture leaves measurement rules unevaluated");
    assert!(
        !skipped.contains("governance.collector_behind_binary"),
        "a collector rule that ran was listed as skipped: {skipped}"
    );
    fs::remove_dir_all(&dir).ok();

    // No log at all → 2; multiple sites without --site → 2; wrong --site → 2.
    let empty = scratch("nolog");
    let (code, _, stderr) = run_check(&empty, &[]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("collect --snapshot"), "{stderr}");

    let multi = scratch("multi");
    store_snapshot(&multi, "site-a", json!({"data": []}));
    store_snapshot(&multi, "site-b", json!({"data": []}));
    let (code, _, stderr) = run_check(&multi, &[]);
    assert_eq!(code, Some(2));
    assert!(
        stderr.contains("site-a") && stderr.contains("site-b"),
        "{stderr}"
    );
    let (code, _, _) = run_check(&multi, &["--site", "nope"]);
    assert_eq!(code, Some(2));
    // And a valid --site runs. Mechanism, measured: {"data":[]} decodes to
    // Some(empty vec) — zero radios, zero findings, zero indeterminates —
    // NOT to an absent endpoint (absent-vs-empty is this repo's named
    // distinction, and it holds in prose too).
    let (code, _, _) = run_check(&multi, &["--site", "site-a"]);
    assert_eq!(code, Some(0));
    fs::remove_dir_all(&empty).ok();
    fs::remove_dir_all(&multi).ok();
}

/// `predict`'s whole job is refusing a claim that cannot fail. These are the
/// ways it nearly shipped one, all found by a hostile-input probe run against
/// the binary rather than by reading the code.
#[test]
fn predict_refuses_the_claims_that_cannot_fail() {
    let root = scratch("predict-refuse");
    store_snapshot_with(
        &root,
        "default",
        json!({"data": [
            {"mac": "aa:bb:cc:dd:ee:ff", "name": "ap1",
             "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": 11}]}
        ]}),
        Some(json!({"data": [
            {"ap": "aa:bb:cc:dd:ee:ff", "time": 1_787_968_800_000u64,
             "wifi_tx_attempts": 1000.0, "tx_retries": 100.0}
        ]})),
    );
    let run = |extra: &[&str]| -> (Option<i32>, String) {
        let mut c = common::uniscope();
        c.arg("predict")
            .arg("--dry-run")
            .args(["--data-dir", root.to_str().unwrap()])
            .args(["--hypothesis", "h"])
            .args(["--expect-metric", "ap.tx_retry_pct"])
            .args(["--expect-subject", "aa:bb:cc:dd:ee:ff"])
            .args(["--expect-stat", "median"]);
        for a in extra {
            c.arg(a);
        }
        let out = c.output().expect("run");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };

    // CONTROL FIRST. Without a case that is ACCEPTED, every refusal below could
    // be the command failing for an unrelated reason and this test would prove
    // nothing.
    let ok: &[&str] = &["--expect-min-samples", "3"];
    fn with<'a>(base: &[&'a str], extra: &[&'a str]) -> Vec<&'a str> {
        let mut v = base.to_vec();
        v.extend_from_slice(extra);
        v
    }
    let with = |extra: &[&'static str]| with(ok, extra);
    let (code, err) = run(&with(&["--expect-below", "15", "--by", "24h"]));
    assert_eq!(code, Some(0), "the valid control was refused: {err}");

    // A bound that is not finite: every comparison against it is false, so the
    // prediction can never be confirmed AND never be refuted.
    //  is omitted: clap parses the leading dash as a flag before any
    // value_parser sees it, which is a CLI-surface fact rather than a gap in
    // the finiteness check.
    for bad in ["NaN", "inf"] {
        let (code, err) = run(&with(&["--expect-below", bad, "--by", "24h"]));
        assert_eq!(code, Some(2), "--expect-below {bad} was accepted");
        assert!(err.contains("finite"), "{err}");
    }

    // A claim that outlives any plausible experiment is the unbounded claim in
    // disguise — the exact hole `claim_valid_ms` exists to close.
    let (code, err) = run(&with(&["--expect-below", "15", "--by", "9999d"]));
    assert_eq!(code, Some(2), "a multi-year claim was accepted");
    assert!(err.contains("ceiling"), "{err}");
    let (code, _) = run(&with(&["--expect-below", "15", "--by", "0h"]));
    assert_eq!(code, Some(2), "an already-expired claim was accepted");

    // Bounds that exclude nothing, and bounds that exclude everything.
    let (code, _) = run(&with(&["--by", "24h"]));
    assert_eq!(code, Some(2), "a prediction with no bound was accepted");
    let (code, err) = run(&with(&[
        "--expect-above",
        "20",
        "--expect-below",
        "10",
        "--by",
        "24h",
    ]));
    assert_eq!(code, Some(2), "crossed bounds were accepted");
    assert!(err.contains("no room"), "{err}");

    // An empty corpus must not satisfy a prediction (rule 3a).
    let (code, err) = run(&[
        "--expect-below",
        "15",
        "--by",
        "24h",
        "--expect-min-samples",
        "0",
    ]);
    assert_eq!(code, Some(2), "--expect-min-samples 0 was accepted");
    assert!(err.contains("empty corpus"), "{err}");

    // Non-dry-run mixed batch: valid config path (`radio_table[wifi0].channel`)
    // + telemetry path (`uplink.type`) + misspelled config path
    // (`radio_table[wifi0].chan`) must refuse atomically without writing to
    // `predictions.jsonl` and attribute the telemetry hint ONLY to `uplink.type`.
    let ledger = root.join("sites/default/predictions.jsonl");
    let before_ledger = std::fs::read_to_string(&ledger).ok();
    let mixed_out = common::uniscope()
        .arg("predict")
        .args(["--data-dir", root.to_str().unwrap()])
        .args(["--hypothesis", "h"])
        .args(["--expect-metric", "ap.tx_retry_pct"])
        .args(["--expect-subject", "aa:bb:cc:dd:ee:ff"])
        .args(["--expect-stat", "median"])
        .args(["--expect-min-samples", "3"])
        .args(["--expect-below", "15", "--by", "24h"])
        .args([
            "--claim-surface",
            "stat_device",
            "--claim-path",
            "radio_table[wifi0].channel",
            "--claim-path",
            "uplink.type",
            "--claim-path",
            "radio_table[wifi0].chan",
        ])
        .output()
        .expect("run non-dry-run mixed batch");
    assert_eq!(
        mixed_out.status.code(),
        Some(2),
        "mixed batch with telemetry/invalid claim was accepted"
    );
    assert_eq!(
        std::fs::read_to_string(&ledger).ok(),
        before_ledger,
        "refused mixed batch mutated predictions.jsonl"
    );
    let err = String::from_utf8_lossy(&mixed_out.stderr);
    assert!(
        err.lines().any(|line| line.starts_with(
            "  uplink.type on \"stat_device\" is excluded as telemetry by this ruleset"
        )) && !err.contains("radio_table[wifi0].channel")
            && err.contains("omit `--claim-*`"),
        "expected exact single-path telemetry refusal hint without misclassifying config typo, got: {err}"
    );

    // Unclassified telemetry surface (`stat_sta`) says the surface is not
    // tracked as configuration rather than calling an arbitrary path telemetry.
    let (code, err) = run(&with(&[
        "--expect-below",
        "15",
        "--by",
        "24h",
        "--claim-surface",
        "stat_sta",
        "--claim-path",
        "invented_field",
    ]));
    assert_eq!(code, Some(2), "unclassified surface was accepted");
    assert!(
        err.contains("surface \"stat_sta\" is not tracked as configuration by this ruleset")
            && !err.contains("is excluded as telemetry"),
        "expected surface-level non-config hint, got: {err}"
    );

    // Dead-surface / departed-subject trailing-window warning: append a newer
    // snapshot 48h later where `report_hourly_ap` returns `[]` (0 rows, as on
    // UniFi Network 11.x). `predict --by 24h` on `ap.tx_retry_pct` succeeds
    // (`--dry-run`) while warning on stderr that 0 usable samples arrived in
    // the trailing 24h window.
    let later_dir = common::unique_scratch("predict-dead-trailing");
    let store = uniscope::log::SnapshotStore::open(&later_dir, "default").unwrap();
    let rs = uniscope::ruleset::Ruleset::embedded().unwrap();
    let make_snap = |at_ms: u64, hourly: serde_json::Value| {
        let mut resp = serde_json::Map::new();
        resp.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": "aa:bb:cc:dd:ee:ff", "name": "ap1"}]}),
        );
        resp.insert("report_hourly_ap".to_string(), hourly);
        let proj = uniscope::log::config_projection(&resp, &rs);
        uniscope::log::Snapshot {
            schema: uniscope::log::SCHEMA,
            collector: "test".to_string(),
            controller: uniscope::log::ControllerInfo {
                base_url: "https://example.invalid".to_string(),
                site_internal_name: "default".to_string(),
                version: None,
            },
            collected_at_ms: Some(at_ms),
            duration_ms: 1,
            drift_hash: uniscope::log::drift_hash(&proj),
            drift_basis: uniscope::log::drift_basis(&rs),
            withheld: std::collections::BTreeMap::new(),
            fetches: vec![],
            responses: resp,
        }
    };
    let h = 3_600_000u64;
    store
        .append(
            &make_snap(
                100 * h,
                json!({"data": [
                    {"ap": "aa:bb:cc:dd:ee:ff", "time": 97 * h, "wifi_tx_attempts": 1000.0, "tx_retries": 100.0},
                    {"ap": "aa:bb:cc:dd:ee:ff", "time": 98 * h, "wifi_tx_attempts": 1000.0, "tx_retries": 120.0}
                ]}),
            ),
            &rs,
        )
        .unwrap();
    store
        .append(&make_snap(148 * h, json!({"data": []})), &rs)
        .unwrap();
    let dead_out = common::uniscope()
        .args([
            "predict",
            "--dry-run",
            "--data-dir",
            later_dir.to_str().unwrap(),
            "--hypothesis",
            "h",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            "aa:bb:cc:dd:ee:ff",
            "--expect-stat",
            "median",
            "--expect-below",
            "15",
            "--expect-min-samples",
            "3",
            "--by",
            "24h",
        ])
        .output()
        .expect("run dead trailing check");
    assert_eq!(dead_out.status.code(), Some(0));
    let dead_stdout = String::from_utf8_lossy(&dead_out.stdout);
    let dead_err = String::from_utf8_lossy(&dead_out.stderr);
    assert!(
        dead_stdout.contains("baseline (2 settled):"),
        "expected nonzero full-log baseline so trailing-window test cannot pass trivially: {dead_stdout}"
    );
    assert!(
        dead_err.contains("warning: subject \"aa:bb:cc:dd:ee:ff\" had 0 usable sample(s)"),
        "expected dead-surface trailing-window warning, got: {dead_err}"
    );
    std::fs::remove_dir_all(&later_dir).ok();

    // THE HEADLINE REFUSAL: a path that matches nothing attributes nothing
    // forever while reading as a claim.
    let (code, err) = run(&with(&[
        "--expect-below",
        "15",
        "--by",
        "24h",
        "--claim-surface",
        "stat_device",
        "--claim-path",
        "radio_table[wifi0].chan",
    ]));
    assert_eq!(code, Some(2), "a misspelled claim path was accepted");
    assert!(
        err.contains("REFUSED") && err.contains("matches nothing") || err.contains("match nothing"),
        "{err}"
    );
    // ...and the correctly-spelled sibling IS accepted, or the refusal above is
    // just the validator rejecting everything.
    let (code, err) = run(&with(&[
        "--expect-below",
        "15",
        "--by",
        "24h",
        "--claim-surface",
        "stat_device",
        "--claim-path",
        "radio_table[wifi0].channel",
    ]));
    assert_eq!(code, Some(0), "a real path was refused: {err}");

    fs::remove_dir_all(&root).ok();
}

/// Three ways a prediction record can fail to do its job. Each is in the class
/// the verb exists to prevent, because the ledger has no revision path.
#[test]
fn predict_records_are_distinguishable_and_fully_validated() {
    let root = scratch("predict-records");
    store_snapshot_with(
        &root,
        "default",
        json!({"data": [
            {"mac": "aa:bb:cc:dd:ee:ff", "name": "ap1",
             "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": 11}]}
        ]}),
        Some(json!({"data": [
            {"ap": "aa:bb:cc:dd:ee:ff", "time": 1_787_968_800_000u64,
             "wifi_tx_attempts": 1000.0, "tx_retries": 100.0}
        ]})),
    );
    let run = |extra: &[&str]| -> (Option<i32>, String, String) {
        let mut c = common::uniscope();
        c.arg("predict")
            .arg("--dry-run")
            .args(["--data-dir", root.to_str().unwrap()])
            .args(["--expect-metric", "ap.tx_retry_pct"])
            .args(["--expect-stat", "median"])
            .args(["--expect-below", "15"])
            .args(["--expect-min-samples", "3"])
            .args(["--by", "24h"]);
        for a in extra {
            c.arg(a);
        }
        let o = c.output().expect("run");
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).to_string(),
            String::from_utf8_lossy(&o.stderr).to_string(),
        )
    };
    let subject = ["--expect-subject", "aa:bb:cc:dd:ee:ff"];

    // 1. TWO MATERIALLY DIFFERENT RECORDS MUST NOT SHARE AN ID. An id hashed
    //    only from the clock and the duration would collide for two
    //    predictions written against the same snapshot with the same --by, in
    //    an append-only ledger.
    let id_of = |out: &str| {
        out.lines()
            .next()
            .unwrap_or("")
            .split_whitespace()
            .last()
            .unwrap_or("")
            .to_string()
    };
    let (_, a, _) = run(&[&["--hypothesis", "one"], &subject[..]].concat());
    let (_, b, _) = run(&[&["--hypothesis", "two"], &subject[..]].concat());
    assert!(!id_of(&a).is_empty());
    assert_ne!(
        id_of(&a),
        id_of(&b),
        "two predictions differing in hypothesis got the same ledger id"
    );

    // 2. ENTITY AND SUBJECT MUST BE VALIDATED TOO. The path and surface were
    //    guarded while the two sibling flags that can equally make a claim match
    //    nothing forever were not.
    let (code, _, err) = run(&[
        "--hypothesis",
        "h",
        "--expect-subject",
        "aa:bb:cc:dd:ee:ff",
        "--claim-surface",
        "stat_device",
        "--claim-path",
        "radio_table[wifi0].channel",
        "--claim-entity",
        "no-such-device",
    ]);
    assert_eq!(
        code,
        Some(2),
        "a claim scoped to a nonexistent entity was accepted"
    );
    assert!(err.contains("names nothing"), "{err}");

    let (code, _, err) = run(&["--hypothesis", "h", "--expect-subject", "99:99:99:99:99:99"]);
    assert_eq!(code, Some(2), "a subject with no data was accepted");
    assert!(err.contains("never be graded"), "{err}");

    // CONTROL: the real entity and subject are accepted, so the two refusals
    // above are not the validator rejecting everything.
    let (code, out, err) = run(&[
        "--hypothesis",
        "h",
        "--expect-subject",
        "aa:bb:cc:dd:ee:ff",
        "--claim-surface",
        "stat_device",
        "--claim-path",
        "radio_table[wifi0].channel",
        "--claim-entity",
        "ap1",
    ]);
    assert_eq!(code, Some(0), "a valid record was refused: {err}");

    // 3. THE HUMAN SUMMARY MUST BE PROOFREADABLE. It said "claim covers 1
    //    path(s)" without naming the path, surface, entity or hypothesis — so
    //    the one class of error that cannot be fixed afterwards was invisible
    //    in the mode an operator actually reads.
    for expected in ["radio_table[wifi0].channel", "stat_device", "ap1"] {
        assert!(
            out.contains(expected),
            "dry-run output omits {expected:?}, so it cannot be proofread:\n{out}"
        );
    }

    // 4. THE HUMAN SUMMARY IS SAFE TO PRINT. The hypothesis is free text (an
    //    agent may have composed it from device names), so control and bidi
    //    characters are escaped for the terminal and carried verbatim in JSON.
    let hostile = "pin \u{1b}[31mch 6\u{1b}[0m \u{202e}oops";
    let (code, out, err) = run(&["--hypothesis", hostile, subject[0], subject[1]]);
    assert_eq!(code, Some(0), "{err}");
    assert!(
        !out.contains('\u{1b}') && !out.contains('\u{202e}'),
        "raw control character in the human summary: {out:?}"
    );
    assert!(out.contains("\\x1b[31mch 6"), "{out}");
    let (code, out, err) = run(&["--hypothesis", hostile, subject[0], subject[1], "--json"]);
    assert_eq!(code, Some(0), "{err}");
    let record: Value = serde_json::from_str(&out).expect("json");
    assert_eq!(
        record["hypothesis"], hostile,
        "JSON must carry the text verbatim"
    );
    fs::remove_dir_all(&root).ok();
}

/// The corpus header ranks intervals; it does not classify them.
///
/// A rule such as "N gap(s) beyond twice the median" classifies: on a real
/// corpus it puts a 120.0032m interval on the list and leaves a 119.9932m one
/// off it — 599 MILLISECONDS deciding, with both rendering as "120m", so no
/// reader could recover the rule. This test reproduces that pair.
#[test]
fn near_identical_intervals_are_not_split_by_a_threshold() {
    let root = common::unique_scratch("interval-ranking");
    let dev = json!([{"mac": "aa:bb:cc:dd:ee:01", "type": "uap", "name": "ap"}]);
    let base = 1_787_972_412_000u64;
    // Spacings: 60m ×3 (typical), then 119.9932m and 120.0032m — the real pair,
    // 599ms apart, that the threshold separated.
    let mut at = base;
    let mut stamps = vec![at];
    for d in [3_600_000u64, 3_600_000, 3_600_000, 7_199_594, 7_200_193] {
        at += d;
        stamps.push(at);
    }
    for t in &stamps {
        store_snapshot_at(&root, "default", dev.clone(), None, *t);
    }
    let (_, out, _) = run_check(&root, &[]);
    let (_, json_out, json_err) = run_check(&root, &["--json"]);
    let machine: Value = serde_json::from_str(&json_out)
        .unwrap_or_else(|e| panic!("machine corpus is not JSON: {e}: {json_err}"));
    let corpus = &machine["corpus"];
    assert_eq!(corpus["readable_snapshots"], 6);
    assert_eq!(corpus["clocked_snapshots"], 6);
    assert_eq!(corpus["intervals"], 5);
    assert_eq!(corpus["median_interval_ms"], 3_600_000);
    let ranked = corpus["longest_intervals"].as_array().unwrap();
    assert_eq!(ranked.len(), 5);
    assert_eq!(ranked[0]["duration_ms"], 7_200_193);
    assert_eq!(ranked[1]["duration_ms"], 7_199_594);
    assert!(corpus["longest_unshown_interval_ms"].is_null());
    // BOTH must appear. Either both or neither is defensible; one and not the
    // other is a cliff the output cannot explain.
    assert_eq!(out.matches("2h00m").count(), 1, "longest missing:\n{out}");
    assert_eq!(out.matches("1h59m").count(), 1, "runner-up missing:\n{out}");
    // The ranking must be ordered and must state its own truncation rule, so a
    // reader knows an unlisted interval is smaller than every listed one.
    assert!(
        out.contains("longest 5 of 5 interval(s)"),
        "the display limit and the total must both be stated:\n{out}"
    );
    let first = out.find("2h00m").expect("longest listed");
    let second = out.find("1h59m").expect("shorter listed");
    assert!(
        first < second,
        "intervals are not ordered longest-first:\n{out}"
    );
    // The control: the word "gap" must not return. It asserts a binary that the
    // data does not support.
    assert!(
        !out.contains("gap("),
        "the classification came back:\n{out}"
    );
}

/// `diff`'s headline is `surface[entity].path` and it LOOKS pasteable into
/// `--claim-path`, which wants the three parts as three flags. The headline
/// itself cannot change — it is the string a `[[quiet]]` rule matches
/// character for character — so the refusal carries the mapping.
#[test]
fn a_pasted_diff_headline_is_split_for_the_operator() {
    let root = common::unique_scratch("headline-split");
    store_snapshot(
        &root,
        "default",
        json!([{"mac": "aa:bb:cc:dd:ee:01", "type": "uap", "name": "AP IW"}]),
    );
    let run = |path: &str| {
        let out = common::uniscope()
            .args(["predict", "--dry-run", "--data-dir"])
            .arg(&root)
            .args([
                "--hypothesis",
                "h",
                "--claim-surface",
                "stat_device",
                "--claim-path",
                path,
                "--expect-metric",
                "ap.tx_retry_pct",
                "--expect-subject",
                "aa:bb:cc:dd:ee:01",
                "--expect-stat",
                "median",
                "--expect-below",
                "15",
                "--expect-min-samples",
                "5",
                "--by",
                "24h",
            ])
            .output()
            .expect("binary runs");
        String::from_utf8_lossy(&out.stderr).to_string()
    };

    let pasted = run("stat_device[AP IW].port_table[5].name");
    assert!(pasted.contains("looks like a `diff` headline"), "{pasted}");
    // The split must be CORRECT, not merely present: `rfind` would match
    // the `].` in `port_table[5].` and produce nonsense.
    assert!(
        pasted.contains("--claim-entity 'AP IW' --claim-path 'port_table[5].name'"),
        "entity/path split is wrong:\n{pasted}"
    );

    // THE CONTROL: an already-relative path is refused for a different reason
    // and must NOT draw the hint. A false positive here tells an operator to
    // restructure a path that was fine.
    let relative = run("port_table[5].no_such_field");
    assert!(relative.contains("REFUSED"), "{relative}");
    assert!(
        !relative.contains("looks like a `diff` headline"),
        "a correct entity-relative path drew the headline hint:\n{relative}"
    );
}

/// A truncated list that does not say it is truncated is read as complete.
///
/// The corpus header showed the 5 longest intervals with no ellipsis. On the
/// live corpus the 6th was 1.2 SECONDS shorter than the 5th, printed the same
/// to the minute, and silently absent — and it was the two-hour hole ending at
/// the NEWEST snapshot, the one every predicate and every `diff` target reads
/// from. A reader following "the longest interval is your resolution limit"
/// concluded recent coverage was hourly.
#[test]
fn the_interval_list_states_what_fell_below_the_cut() {
    let root = common::unique_scratch("interval-truncation");
    let dev = json!([{"mac": "aa:bb:cc:dd:ee:01", "type": "uap", "name": "ap"}]);
    let base = 1_787_972_412_000u64;
    // Seven intervals so two fall below a five-row cut.
    let mut at = base;
    store_snapshot_at(&root, "default", dev.clone(), None, at);
    for d in [
        3_600_000u64,
        42_000_000,
        20_000_000,
        7_300_000,
        7_250_000,
        7_200_000,
        7_150_000,
    ] {
        at += d;
        store_snapshot_at(&root, "default", dev.clone(), None, at);
    }
    let (_, out, _) = run_check(&root, &[]);
    let (_, json_out, json_err) = run_check(&root, &["--json"]);
    let machine: Value = serde_json::from_str(&json_out)
        .unwrap_or_else(|e| panic!("machine corpus is not JSON: {e}: {json_err}"));
    let corpus = &machine["corpus"];
    assert_eq!(corpus["intervals"], 7);
    assert_eq!(corpus["longest_intervals"].as_array().unwrap().len(), 5);
    assert_eq!(
        corpus["intervals"].as_u64().unwrap()
            - corpus["longest_intervals"].as_array().unwrap().len() as u64,
        2
    );
    assert_eq!(corpus["longest_unshown_interval_ms"], 7_150_000);
    assert!(
        out.contains("… and 2 more, none longer than 2h00m"),
        "the cut is missing or rounded down below the omitted interval:\n{out}"
    );
    // The control: with nothing below the cut, do not claim there is.
    let small = common::unique_scratch("interval-no-truncation");
    let mut at = base;
    store_snapshot_at(&small, "default", dev.clone(), None, at);
    for d in [3_600_000u64, 3_600_000] {
        at += d;
        store_snapshot_at(&small, "default", dev.clone(), None, at);
    }
    let (_, out2, _) = run_check(&small, &[]);
    assert!(
        !out2.contains("and 0 more") && !out2.contains("more, none longer"),
        "claimed a truncation that did not happen:\n{out2}"
    );
}

#[test]
fn predict_distinct_min_samples_produce_distinct_ids_and_scopes_entity_to_surface() {
    let root = common::unique_scratch("predict-scope-and-id");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let ruleset = Ruleset::embedded().unwrap();
    let t0 = 1_787_968_800_000u64;
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": "aa:bb:cc:dd:ee:01", "name": "ap1",
             "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": 11}]}
        ]}),
    );
    responses.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [
            {"_id": "wlan1", "name": "ssid-1", "enabled": true}
        ]}),
    );
    responses.insert(
        "report_hourly_ap".to_string(),
        json!({"data": [
            {"ap": "aa:bb:cc:dd:ee:01", "time": t0 - 3_600_000,
             "wifi_tx_attempts": 1000.0, "tx_retries": 100.0}
        ]}),
    );
    let mut s = Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".into(),
        controller: ControllerInfo {
            base_url: "https://test".into(),
            site_internal_name: "default".into(),
            version: None,
        },
        collected_at_ms: Some(t0),
        duration_ms: 1,
        drift_hash: String::new(),
        drift_basis: vec![],
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses,
    };
    s.drift_hash =
        uniscope::log::drift_hash(&uniscope::log::config_projection(&s.responses, &ruleset));
    store.append(&s, &ruleset).unwrap();

    let run = |extra: &[&str]| {
        let mut c = common::uniscope();
        c.args([
            "predict",
            "--dry-run",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "same hypothesis",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            "aa:bb:cc:dd:ee:01",
            "--expect-stat",
            "median",
            "--expect-below",
            "15",
            "--by",
            "24h",
        ]);
        for a in extra {
            c.arg(a);
        }
        c.output().unwrap()
    };

    // Distinct --expect-min-samples must produce distinct content-addressed IDs.
    let o1 = run(&["--expect-min-samples", "3"]);
    let o2 = run(&["--expect-min-samples", "6"]);
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(o2.status.code(), Some(0));
    let j1: Value = serde_json::from_slice(&o1.stdout).unwrap();
    let j2: Value = serde_json::from_slice(&o2.stdout).unwrap();
    assert_ne!(
        j1["id"], j2["id"],
        "predictions differing only in min_samples collided on id"
    );

    // Entity from rest_wlanconf ("ssid-1") MUST be refused when claiming stat_device.
    let cross = run(&[
        "--expect-min-samples",
        "3",
        "--claim-surface",
        "stat_device",
        "--claim-path",
        "radio_table[wifi0].channel",
        "--claim-entity",
        "ssid-1",
    ]);
    assert_eq!(
        cross.status.code(),
        Some(2),
        "entity from another surface was accepted for stat_device"
    );

    // Stable MAC entity_key on stat_device MUST be accepted.
    let by_mac = run(&[
        "--expect-min-samples",
        "3",
        "--claim-surface",
        "stat_device",
        "--claim-path",
        "radio_table[wifi0].channel",
        "--claim-entity",
        "aa:bb:cc:dd:ee:01",
    ]);
    assert_eq!(
        by_mac.status.code(),
        Some(0),
        "MAC entity_key on claimed surface was refused: {}",
        String::from_utf8_lossy(&by_mac.stderr)
    );
    fs::remove_dir_all(&root).ok();
}

#[test]
fn check_json_corroborates_channel_not_in_effect_with_radar_event_from_all_jsonl() {
    let root = scratch("check-radar-corroboration");
    let now_ms: u64 = 1_788_000_000_000;
    store_snapshot_at(
        &root,
        "s",
        json!({
            "meta": {"rc": "ok"},
            "data": [{
                "mac": "aa:bb:cc:dd:ee:01",
                "name": "attic-ap",
                "type": "uap",
                "radio_table": [{
                    "name": "wifi1",
                    "radio": "na",
                    "channel": 52,
                    "ht": "80"
                }],
                "radio_table_stats": [{
                    "name": "wifi1",
                    "radio": "na",
                    "channel": 36,
                    "bw": 80,
                    "state": "RUN"
                }]
            }]
        }),
        None,
        now_ms,
    );

    let events_dir = root.join("sites").join("s").join("events");
    fs::create_dir_all(&events_dir).unwrap();
    let radar_line = uniscope::events::StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(now_ms),
        id: "evt-radar-1".to_string(),
        ts_ms: now_ms - 3_600_000,
        record: json!({
            "id": "evt-radar-1",
            "timestamp": now_ms - 3_600_000,
            "key": "AP_DETECTED_RADAR_V2",
            "parameters": {
                "DEVICE": {"id": "aa:bb:cc:dd:ee:01", "name": "attic-ap"}
            }
        }),
    };
    fs::write(
        events_dir.join("all.jsonl"),
        format!("{}\n", serde_json::to_string(&radar_line).unwrap()),
    )
    .unwrap();

    let (code, stdout, stderr) = run_check(&root, &["--json"]);
    assert_eq!(code, Some(1), "stderr={stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    let finding = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "governance.channel_not_in_effect")
        .expect("channel_not_in_effect finding present");
    let radar_ev = finding["evidence"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "radar event corroboration")
        .expect("radar event corroboration evidence should be attached");
    assert_eq!(radar_ev["source"], "events/all");
    let val = radar_ev["value"].as_str().unwrap();
    assert!(
        val.contains("AP_DETECTED_RADAR_V2") && val.contains("evt-radar-1"),
        "unexpected radar corroboration value: {val}"
    );
    fs::remove_dir_all(&root).ok();
}

#[test]
fn check_cli_wires_collector_transport_health_from_collector_runs_jsonl() {
    use uniscope::events::{CollectorRun, append_collector_run};

    let root = scratch("collector-runs-cli");
    store_snapshot(&root, "default", json!({"data": []}));

    // Without collector_runs.jsonl: clean exit 0, no finding, not claimed evaluated.
    let (code0, stdout0, stderr0) = run_check(&root, &["--json"]);
    assert_eq!(code0, Some(0), "stderr={stderr0}");
    let r0: Value = serde_json::from_str(&stdout0).unwrap();
    assert!(
        !r0["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "governance.collector_transport_failures")
    );
    assert!(
        !r0["rules_evaluated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "governance.collector_transport_failures")
    );

    // Append 18 ok runs + 2 failed runs (10% >= threshold) -> Warn finding, exit 1.
    let site_dir = root.join("sites").join("default");
    for i in 0..18u64 {
        append_collector_run(
            &site_dir,
            &CollectorRun {
                ts_ms: Some(1_788_000_000_000 + i * 60_000),
                mode: "snapshot".to_string(),
                ok: true,
                error: None,
            },
        )
        .unwrap();
    }
    for i in 18..20u64 {
        append_collector_run(
            &site_dir,
            &CollectorRun {
                ts_ms: Some(1_788_000_000_000 + i * 60_000),
                mode: "snapshot+events".to_string(),
                ok: false,
                error: Some("HTTP 503 Service Unavailable".to_string()),
            },
        )
        .unwrap();
    }

    let (code1, stdout1, stderr1) = run_check(&root, &["--json"]);
    assert_eq!(code1, Some(1), "stderr={stderr1}");
    let r1: Value = serde_json::from_str(&stdout1).unwrap();
    assert!(
        r1["rules_evaluated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "governance.collector_transport_failures")
    );
    let finding = r1["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "governance.collector_transport_failures")
        .expect("transport failure finding present");
    assert_eq!(finding["severity"], "warn");
    assert_eq!(finding["sle"], "meta");
    assert_eq!(finding["confidence"], "high");

    fs::remove_dir_all(&root).ok();
}

#[test]
fn predict_refuses_path_that_does_not_exist_on_claimed_entity() {
    let root = common::unique_scratch("predict-entity-path-tuple");
    let store = SnapshotStore::open(&root, "default").unwrap();
    let ruleset = Ruleset::embedded().unwrap();
    let t0 = 1_787_968_800_000u64;
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "aa:bb:cc:dd:ee:01",
                "name": "ap",
                "type": "uap",
                "radio_table": [{"radio": "wifi0", "name": "wifi0", "channel": 11}]
            },
            {
                "mac": "aa:bb:cc:dd:ee:02",
                "name": "switch",
                "type": "usw",
                "port_table": [{"port_idx": 1, "name": "Port 1", "poe_mode": "auto"}]
            }
        ]}),
    );
    responses.insert(
        "report_hourly_ap".to_string(),
        json!({"data": [
            {"ap": "aa:bb:cc:dd:ee:01", "time": t0 - 3_600_000,
             "wifi_tx_attempts": 1000.0, "tx_retries": 100.0}
        ]}),
    );
    let mut s = Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".into(),
        controller: ControllerInfo {
            base_url: "https://test".into(),
            site_internal_name: "default".into(),
            version: None,
        },
        collected_at_ms: Some(t0),
        duration_ms: 1,
        drift_hash: String::new(),
        drift_basis: vec![],
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses,
    };
    s.drift_hash =
        uniscope::log::drift_hash(&uniscope::log::config_projection(&s.responses, &ruleset));
    store.append(&s, &ruleset).unwrap();

    let run = |entity: &str| {
        common::uniscope()
            .args([
                "predict",
                "--dry-run",
                "--data-dir",
                root.to_str().unwrap(),
                "--hypothesis",
                "pinning wifi0 channel",
                "--claim-surface",
                "stat_device",
                "--claim-path",
                "radio_table[wifi0].channel",
                "--claim-entity",
                entity,
                "--expect-metric",
                "ap.tx_retry_pct",
                "--expect-subject",
                "aa:bb:cc:dd:ee:01",
                "--expect-stat",
                "median",
                "--expect-below",
                "15",
                "--expect-min-samples",
                "2",
                "--by",
                "24h",
            ])
            .output()
            .unwrap()
    };

    // Switch exists on stat_device and radio_table[wifi0].channel exists on stat_device
    // (on the AP), but NOT on the switch -> MUST refuse exit 2 naming the mismatched tuple.
    let bad = run("switch");
    assert_eq!(
        bad.status.code(),
        Some(2),
        "switch + AP radio_table path was accepted: stdout={} stderr={}",
        String::from_utf8_lossy(&bad.stdout),
        String::from_utf8_lossy(&bad.stderr)
    );
    let bad_err = String::from_utf8_lossy(&bad.stderr);
    assert!(
        bad_err.contains("REFUSED")
            && bad_err.contains("switch")
            && bad_err.contains("radio_table[wifi0].channel"),
        "refusal did not name mismatched (entity, path) tuple: {bad_err}"
    );

    // Same path scoped by switch's MAC entity_key must also refuse exit 2.
    let bad_mac = run("aa:bb:cc:dd:ee:02");
    assert_eq!(bad_mac.status.code(), Some(2));

    // Control: claiming the same path on the AP (by name and by MAC) succeeds.
    let ok = run("ap");
    assert_eq!(
        ok.status.code(),
        Some(0),
        "valid AP (entity, path) tuple was refused: {}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let ok_mac = run("aa:bb:cc:dd:ee:01");
    assert_eq!(
        ok_mac.status.code(),
        Some(0),
        "valid AP MAC (entity, path) tuple was refused: {}",
        String::from_utf8_lossy(&ok_mac.stderr)
    );

    fs::remove_dir_all(&root).ok();
}

#[test]
fn check_since_excludes_older_snapshots_and_reports_window_in_both_modes() {
    let dir = scratch("check-since");
    let newest_ms: u64 = 1_788_000_000_000;
    let one_hour_ms: u64 = 3_600_000;
    let one_day_ms: u64 = 86_400_000;

    let clean_device = json!({"data": [{
        "mac": "02:00:00:00:00:31",
        "name": "ap-1",
        "uplink": {"type": "wire"},
        "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6}],
        "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
    }]});

    // 2 older snapshots (> 24h before newest) and 2 recent snapshots (within 24h).
    store_snapshot_at(
        &dir,
        "default",
        clean_device.clone(),
        None,
        newest_ms - 5 * one_day_ms,
    );
    store_snapshot_at(
        &dir,
        "default",
        clean_device.clone(),
        None,
        newest_ms - 2 * one_day_ms,
    );
    store_snapshot_at(
        &dir,
        "default",
        clean_device.clone(),
        None,
        newest_ms - 6 * one_hour_ms,
    );
    store_snapshot_at(&dir, "default", clean_device, None, newest_ms);

    // JSON mode: reports since_ms and excluded_before_since, readable_snapshots == 2.
    let (code, stdout, stderr) = run_check(&dir, &["--since", "24h", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(report["corpus"]["readable_snapshots"], 2);
    assert_eq!(report["corpus"]["since_ms"], one_day_ms);
    assert_eq!(report["corpus"]["excluded_before_since"], 2);

    // Human mode: prints the --since window line with excluded count.
    let (code, stdout, stderr) = run_check(&dir, &["--since", "24h"]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("window: --since 24h") && stdout.contains("2 older snapshot(s) excluded"),
        "missing window summary in human output: {stdout}"
    );

    // Bad duration refuses with exit 2.
    let (code, _, stderr) = run_check(&dir, &["--since", "15m"]);
    assert_eq!(code, Some(2));
    assert!(stderr.contains("--since"), "{stderr}");

    // Boundary-second precision: anchor at T + 1h + 500ms -> cutoff = T + 500ms
    // (cutoff_sec = T/1000). A snapshot at T + 200ms (same UTC second, < cutoff)
    // must be excluded while a snapshot at T + 700ms (same UTC second, >= cutoff)
    // must be loaded and included!
    let bdir = scratch("check-since-boundary-sec");
    let t_sec: u64 = 1_788_000_000_000;
    let dev = json!({"data": [{
        "mac": "02:00:00:00:00:32",
        "name": "ap-b",
        "uplink": {"type": "wire"},
        "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6}],
        "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
    }]});
    store_snapshot_at(&bdir, "default", dev.clone(), None, t_sec + 200);
    store_snapshot_at(&bdir, "default", dev.clone(), None, t_sec + 700);
    store_snapshot_at(&bdir, "default", dev, None, t_sec + one_hour_ms + 500);

    let (code, stdout, stderr) = run_check(&bdir, &["--since", "1h", "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let breport: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(
        breport["corpus"]["readable_snapshots"], 2,
        "boundary-second snapshot at >= cutoff_ms must be included: {breport:#?}"
    );
    assert_eq!(breport["corpus"]["excluded_before_since"], 1);

    fs::remove_dir_all(&bdir).ok();
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn check_cli_wires_dfs_radar_recurring_from_all_jsonl_and_refuses_when_absent() {
    let dir = scratch("check-dfs-radar-recurring");
    let now_ms: u64 = 1_788_000_000_000;
    let ap_mac = "02:00:00:00:dd:01";
    store_snapshot_at(
        &dir,
        "default",
        json!({"data": [{
            "mac": ap_mac,
            "name": "attic-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 100, "ht": 80}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 100, "bw": 80}]
        }]}),
        None,
        now_ms,
    );

    // 1. Without events/all.jsonl, governance.dfs_radar_recurring must emit Indeterminate
    //    and MUST NOT appear in rules_evaluated.
    let (code, stdout, stderr) = run_check(&dir, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(
        report["indeterminate"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["rule"] == "governance.dfs_radar_recurring"),
        "missing all.jsonl must emit Indeterminate for governance.dfs_radar_recurring: {report:#?}"
    );
    assert!(
        !report["rules_evaluated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "governance.dfs_radar_recurring"),
        "missing all.jsonl must NOT mark governance.dfs_radar_recurring evaluated"
    );

    // 2. Write 3 radar events on channel 100 into events/all.jsonl -> Warn + exit 1.
    let events_dir = dir.join("sites").join("default").join("events");
    fs::create_dir_all(&events_dir).unwrap();
    let mut lines = Vec::new();
    for i in 0..3u64 {
        let ts = now_ms - (3 - i) * 3_600_000;
        let line = uniscope::events::StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(now_ms),
            id: format!("radar-{i}"),
            ts_ms: ts,
            record: json!({
                "id": format!("radar-{i}"),
                "timestamp": ts,
                "key": "AP_DETECTED_RADAR_V2",
                "parameters": {
                    "DEVICE": {"id": ap_mac, "name": "attic-ap"},
                    "CHANNEL": {"id": "100", "name": "100"}
                }
            }),
        };
        lines.push(serde_json::to_string(&line).unwrap());
    }
    fs::write(
        events_dir.join("all.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();

    let (code, stdout, stderr) = run_check(&dir, &["--json"]);
    assert_eq!(
        code,
        Some(1),
        "3 radar hits should Warn and exit 1: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(
        report["rules_evaluated"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "governance.dfs_radar_recurring"),
        "governance.dfs_radar_recurring must be in rules_evaluated"
    );
    let dfs_findings: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule"] == "governance.dfs_radar_recurring")
        .collect();
    assert_eq!(dfs_findings.len(), 1, "expected 1 DFS finding: {report:#?}");
    assert_eq!(dfs_findings[0]["severity"], "warn");
    assert_eq!(dfs_findings[0]["subject"]["name"], "attic-ap");

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn check_cli_wires_roaming_event_rules_and_honors_since() {
    let dir = scratch("check-roaming-events-since");
    let now_ms: u64 = 1_788_000_000_000;
    let hour_ms: u64 = 3_600_000;
    let ap_a = "02:00:00:00:ee:01";
    let ap_b = "02:00:00:00:ee:02";
    let client_mac = "02:00:00:00:c0:01";

    store_snapshot_at(
        &dir,
        "default",
        json!({"data": [
            {
                "mac": ap_a,
                "name": "east-ap",
                "uplink": {"type": "wire"},
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "ht": 40}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "bw": 40}]
            },
            {
                "mac": ap_b,
                "name": "west-ap",
                "uplink": {"type": "wire"},
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44, "ht": 40}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 40}]
            }
        ]}),
        None,
        now_ms,
    );

    // 1. Without events/all.jsonl, both roaming event rules emit Indeterminate
    //    and MUST NOT appear in rules_evaluated.
    let (code, stdout, stderr) = run_check(&dir, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    for rule in [
        "roaming.client_ping_pong",
        "roaming.client_roam_sticky_or_degraded",
    ] {
        assert!(
            report["indeterminate"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["rule"] == rule),
            "missing all.jsonl must emit Indeterminate for {rule}: {report:#?}"
        );
        assert!(
            !report["rules_evaluated"]
                .as_array()
                .unwrap()
                .iter()
                .any(|r| r == rule),
            "missing all.jsonl must NOT mark {rule} evaluated"
        );
    }

    // 2. Write a 5-roam (4-alternation) ping-pong + sticky burst at 48h ago.
    let events_dir = dir.join("sites").join("default").join("events");
    fs::create_dir_all(&events_dir).unwrap();
    let burst_base = now_ms - 48 * hour_ms;
    let mut lines = Vec::new();
    for i in 0..5u64 {
        let (from_ap, to_ap) = if i % 2 == 0 {
            (ap_a, ap_b)
        } else {
            (ap_b, ap_a)
        };
        let ts = burst_base + i * 5 * 60_000;
        let line = uniscope::events::StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(now_ms),
            id: format!("roam-{i}"),
            ts_ms: ts,
            record: json!({
                "id": format!("roam-{i}"),
                "timestamp": ts,
                "key": "CLIENT_ROAMED_2",
                "parameters": {
                    "CLIENT": {"id": client_mac, "name": "roaming-phone"},
                    "DEVICE_FROM": {"id": from_ap},
                    "DEVICE_TO": {"id": to_ap},
                    "PREVIOUS_SIGNAL_STRENGTH": {"name": "-80"},
                    "SIGNAL_STRENGTH": {"name": "-86"}
                }
            }),
        };
        lines.push(serde_json::to_string(&line).unwrap());
    }
    fs::write(
        events_dir.join("all.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();

    // Without --since: burst is included -> ping-pong Warn (exit 1) + sticky Info.
    let (code, stdout, stderr) = run_check(&dir, &["--json"]);
    assert_eq!(
        code,
        Some(1),
        "ping-pong burst without --since should Warn and exit 1: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "roaming.client_ping_pong" && f["severity"] == "warn"),
        "expected roaming.client_ping_pong Warn: {report:#?}"
    );
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "roaming.client_roam_sticky_or_degraded"
                && f["severity"] == "info"),
        "expected roaming.client_roam_sticky_or_degraded Info: {report:#?}"
    );

    // 3. With --since 24h: the 48h-old burst is excluded by events_after_ms -> exit 0,
    //    no ping-pong finding, and sticky_or_degraded reports Indeterminate (0 paired roams).
    let (code, stdout, stderr) = run_check(&dir, &["--since", "24h", "--json"]);
    assert_eq!(
        code,
        Some(0),
        "--since 24h must exclude 48h-old ping-pong burst and exit 0: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(
        !report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "roaming.client_ping_pong"),
        "--since 24h must exclude 48h-old ping-pong burst: {report:#?}"
    );
    assert!(
        report["indeterminate"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["rule"] == "roaming.client_roam_sticky_or_degraded"),
        "--since 24h with 0 remaining roams must emit Indeterminate for sticky_or_degraded"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn check_cli_wires_mesh_flap_and_wan_events_from_all_jsonl_and_honors_since() {
    let dir = scratch("check-mesh-wan-events-since");
    let now_ms: u64 = 1_788_000_000_000;
    let hour_ms: u64 = 3_600_000;
    let mesh_ap = "02:00:00:00:f1:01";

    store_snapshot_at(
        &dir,
        "default",
        json!({"data": [{
            "mac": mesh_ap,
            "name": "garage-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "ht": 40}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "bw": 40}]
        }]}),
        None,
        now_ms,
    );

    // 1. Without events/all.jsonl, both event-backed rules must emit event-scoped Indeterminate.
    let (code, stdout, stderr) = run_check(&dir, &["--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    for rule in ["ap_health.mesh_backhaul_degraded", "wan.health_degraded"] {
        assert!(
            report["indeterminate"].as_array().unwrap().iter().any(|i| {
                i["rule"] == rule
                    && i["subject"]["scope"] == "events"
                    && i["reason"]
                        .as_str()
                        .unwrap_or("")
                        .contains("events/all.jsonl")
            }),
            "missing all.jsonl must emit events-scoped Indeterminate for {rule}: {report:#?}"
        );
    }

    // 2. Write 4 DEVICE_MESHED / DEVICE_STOP_MESH events + 1 NETWORK_WAN_FAILED_2 +
    //    2 ISP_PACKET_LOSS_2 events at 48h ago into events/all.jsonl.
    let events_dir = dir.join("sites").join("default").join("events");
    fs::create_dir_all(&events_dir).unwrap();
    let burst_base = now_ms - 48 * hour_ms;
    let mut lines = Vec::new();
    for (i, key) in [
        "DEVICE_MESHED",
        "DEVICE_STOP_MESH",
        "DEVICE_MESHED",
        "DEVICE_STOP_MESH",
    ]
    .iter()
    .enumerate()
    {
        let ts = burst_base + (i as u64) * 5 * 60_000;
        let line = uniscope::events::StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(now_ms),
            id: format!("mesh-{i}"),
            ts_ms: ts,
            record: json!({
                "id": format!("mesh-{i}"),
                "timestamp": ts,
                "key": key,
                "parameters": {
                    "DEVICE": {"id": mesh_ap},
                    "MESH_PARENT": {"name": "main-ap"}
                }
            }),
        };
        lines.push(serde_json::to_string(&line).unwrap());
    }
    for (i, key) in [
        "NETWORK_WAN_FAILED_2",
        "ISP_PACKET_LOSS_2",
        "ISP_PACKET_LOSS_2",
    ]
    .iter()
    .enumerate()
    {
        let ts = burst_base + (i as u64 + 10) * 60_000;
        let line = uniscope::events::StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(now_ms),
            id: format!("wan-{i}"),
            ts_ms: ts,
            record: json!({
                "id": format!("wan-{i}"),
                "timestamp": ts,
                "key": key
            }),
        };
        lines.push(serde_json::to_string(&line).unwrap());
    }
    fs::write(
        events_dir.join("all.jsonl"),
        format!("{}\n", lines.join("\n")),
    )
    .unwrap();

    // Without --since: both findings fire at Warn and exit 1.
    let (code, stdout, stderr) = run_check(&dir, &["--json"]);
    assert_eq!(
        code,
        Some(1),
        "mesh flap + WAN events without --since should Warn and exit 1: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(
        report["findings"].as_array().unwrap().iter().any(|f| {
            f["rule"] == "ap_health.mesh_backhaul_degraded"
                && f["severity"] == "warn"
                && f["subject"]["name"] == "garage-ap"
        }),
        "expected ap_health.mesh_backhaul_degraded Warn for garage-ap: {report:#?}"
    );
    assert!(
        report["findings"].as_array().unwrap().iter().any(|f| {
            f["rule"] == "wan.health_degraded"
                && f["severity"] == "warn"
                && f["summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains("NETWORK_WAN_FAILED")
                && f["summary"]
                    .as_str()
                    .unwrap_or("")
                    .contains("ISP_PACKET_LOSS")
        }),
        "expected wan.health_degraded Warn with both event types: {report:#?}"
    );

    // 3. With --since 24h: the 48h-old events are excluded -> neither finding fires, exit 0.
    let (code, stdout, stderr) = run_check(&dir, &["--since", "24h", "--json"]);
    assert_eq!(
        code,
        Some(0),
        "--since 24h must exclude 48h-old mesh/WAN events and exit 0: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(
        !report["findings"].as_array().unwrap().iter().any(|f| {
            f["rule"] == "ap_health.mesh_backhaul_degraded" || f["rule"] == "wan.health_degraded"
        }),
        "--since 24h must exclude 48h-old mesh/WAN findings: {report:#?}"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn check_severity_warn_hides_info_in_human_output_while_preserving_warn_indet_json_and_exit_code() {
    let dir = scratch("check-severity-warn");
    // One device with:
    // - wifi0 channel: "auto" -> Info finding (governance.channel_auto)
    // - wifi1 channel: 100 vs operating 36 -> Warn finding (governance.channel_not_in_effect)
    // - missing hourly/event surfaces -> INDET refusals + not-evaluated list
    store_snapshot(
        &dir,
        "default",
        json!({"data": [{
            "mac": "02:00:00:00:00:41",
            "name": "attic",
            "uplink": {"type": "wire"},
            "radio_table": [
                {"name": "wifi0", "radio": "ng", "channel": "auto"},
                {"name": "wifi1", "radio": "na", "channel": 100}
            ],
            "radio_table_stats": [
                {"name": "wifi0", "radio": "ng", "channel": 6},
                {"name": "wifi1", "radio": "na", "channel": 36}
            ]
        }]}),
    );

    // Control: default human output shows both INFO and WARN, plus INDET.
    let (code_default, out_default, err_default) = run_check(&dir, &[]);
    assert_eq!(code_default, Some(1), "{err_default}");
    assert!(
        out_default.contains("INFO   governance.channel_auto"),
        "control must emit Info finding:\n{out_default}"
    );
    assert!(
        out_default.contains("WARN   governance.channel_not_in_effect"),
        "control must emit Warn finding:\n{out_default}"
    );
    assert!(
        out_default.contains("INDET"),
        "control must emit INDET:\n{out_default}"
    );

    // --severity warn in human mode: hides INFO, prints hidden-count note + total count,
    // keeps WARN, INDET, corpus header, not-evaluated list, and exit code 1.
    let (code_warn, out_warn, err_warn) = run_check(&dir, &["--severity", "warn"]);
    assert_eq!(code_warn, Some(1), "{err_warn}");
    assert!(
        !out_warn.contains("INFO   governance.channel_auto"),
        "--severity warn must hide Info findings:\n{out_warn}"
    );
    assert!(
        out_warn.contains("WARN   governance.channel_not_in_effect"),
        "--severity warn must keep Warn findings:\n{out_warn}"
    );
    assert!(
        out_warn.contains("info finding(s) hidden by --severity warn"),
        "--severity warn must print hidden-count note:\n{out_warn}"
    );
    assert!(
        out_warn.contains("log: 1 snapshot(s)"),
        "--severity warn must keep corpus header:\n{out_warn}"
    );
    assert!(
        out_warn.contains("not evaluated on this log"),
        "--severity warn must keep not-evaluated list:\n{out_warn}"
    );
    assert!(
        out_warn.contains("INDET"),
        "--severity warn must keep INDET refusals:\n{out_warn}"
    );

    // --severity warn with --json leaves full findings completely unchanged.
    let (code_json, out_json, err_json) = run_check(&dir, &["--severity", "warn", "--json"]);
    assert_eq!(code_json, Some(1), "{err_json}");
    let report: Value = serde_json::from_str(&out_json).expect("valid JSON");
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "governance.channel_auto" && f["severity"] == "info"),
        "--json must keep Info findings unchanged even with --severity warn: {report:#?}"
    );
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "governance.channel_not_in_effect" && f["severity"] == "warn"),
        "--json must keep Warn findings: {report:#?}"
    );

    // Duplicate AP display names must keep their MAC disambiguator under
    // `--severity warn` even when the sibling AP's finding is Info-only.
    let ddir = scratch("check-severity-warn-dup-name");
    store_snapshot(
        &ddir,
        "default",
        json!({"data": [
            {
                "mac": "02:00:00:00:dd:01",
                "name": "AP IW",
                "uplink": {"type": "wire"},
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36}]
            },
            {
                "mac": "02:00:00:00:dd:02",
                "name": "AP IW",
                "uplink": {"type": "wire"},
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": "auto"}],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149}]
            }
        ]}),
    );
    let (code_dup, out_dup, err_dup) = run_check(&ddir, &["--severity", "warn"]);
    assert_eq!(code_dup, Some(1), "{err_dup}");
    assert!(
        out_dup.contains("AP IW:na (02:00:00:00:dd:01)"),
        "--severity warn dropped MAC disambiguator on duplicate AP name:\n{out_dup}"
    );
    fs::remove_dir_all(&ddir).ok();

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn global_data_dir_and_site_work_before_and_after_subcommand() {
    let dir = scratch("global-flags-placement");
    // Two sites so --site is load-bearing (cannot silently auto-resolve).
    store_snapshot(
        &dir,
        "site-a",
        json!({"data": [{"mac": "02:00:00:00:aa:01", "name": "AP-A", "type": "uap"}]}),
    );
    store_snapshot(
        &dir,
        "site-b",
        json!({"data": [{"mac": "02:00:00:00:bb:01", "name": "AP-B", "type": "uap"}]}),
    );

    // 1. Before subcommand: `uniscope --data-dir <dir> --site site-b check --json`
    let before = common::uniscope()
        .arg("--data-dir")
        .arg(&dir)
        .args(["--site", "site-b", "check", "--json"])
        .output()
        .expect("binary runs");
    assert_eq!(
        before.status.code(),
        Some(0),
        "before-subcommand placement failed: {}",
        String::from_utf8_lossy(&before.stderr)
    );
    let before_json: Value =
        serde_json::from_slice(&before.stdout).expect("before-subcommand stdout is valid JSON");

    // 2. After subcommand: `uniscope check --data-dir <dir> --site site-b --json`
    let after = common::uniscope()
        .args(["check", "--data-dir"])
        .arg(&dir)
        .args(["--site", "site-b", "--json"])
        .output()
        .expect("binary runs");
    assert_eq!(
        after.status.code(),
        Some(0),
        "after-subcommand placement failed: {}",
        String::from_utf8_lossy(&after.stderr)
    );
    let after_json: Value =
        serde_json::from_slice(&after.stdout).expect("after-subcommand stdout is valid JSON");

    assert_eq!(
        before_json, after_json,
        "global flag placement must produce identical reports"
    );

    fs::remove_dir_all(&dir).ok();
}

#[test]
fn list_rules_refuses_conflicting_flags_and_renders_grouped_catalog() {
    // `--json` promises a CheckReport, never human catalog text.
    for bad in [
        &["check", "--list-rules", "--json"][..],
        &["check", "--list-rules", "--since", "7d"][..],
        &["check", "--list-rules", "--severity", "warn"][..],
        &["check", "--list-rules", "--config", "nonexistent.toml"][..],
        &["check", "--list-rules", "--rule", "governance.*"][..],
    ] {
        let out = common::uniscope().args(bad).output().expect("binary runs");
        assert_eq!(out.status.code(), Some(2), "{bad:?} must exit 2");
        assert!(
            out.stdout.is_empty(),
            "human text leaked on {bad:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    let ok = common::uniscope()
        .args(["check", "--list-rules"])
        .output()
        .expect("binary runs");
    assert_eq!(ok.status.code(), Some(0));
    let stdout = String::from_utf8(ok.stdout).unwrap();
    for heading in [
        "Governance & WLAN:",
        "Capacity & Interference:",
        "Coverage & Throughput:",
        "Roaming:",
        "AP & Wired Health:",
        "WAN:",
    ] {
        assert!(stdout.contains(heading), "missing {heading:?}:\n{stdout}");
    }
    assert!(
        !stdout.contains("Other:"),
        "every rule in rule_catalog() must belong to a named domain section:\n{stdout}"
    );
}

#[test]
fn check_rule_filter_enforces_typos_isolates_rules_and_uses_newest_fast_path() {
    let dir = scratch("check-rule-filter");
    let t0 = 1_787_972_412_000u64;
    let day = 86_400_000u64;

    let dev = json!({"data": [{
        "mac": "02:00:00:00:00:20",
        "name": "Office AP",
        "type": "uap",
        "radio_table": [
            {"name": "wifi0", "radio": "ng", "channel": "auto"},
            {"name": "wifi1", "radio": "na", "channel": 36}
        ],
        "radio_table_stats": [
            {"name": "wifi0", "radio": "ng", "channel": 6},
            {"name": "wifi1", "radio": "na", "channel": 100}
        ]
    }]});

    store_snapshot_at(&dir, "default", dev.clone(), None, t0);
    store_snapshot_at(&dir, "default", dev.clone(), None, t0 + day);
    store_snapshot_at(&dir, "default", dev.clone(), None, t0 + 2 * day);

    // Corrupt the oldest snapshot on disk so we can prove predicate-only `--rule`
    // takes the O(1) `load_newest` fast-path without touching historical archives!
    let store = SnapshotStore::open_readonly(&dir, "default").unwrap();
    let snaps = store.list().unwrap().snapshots;
    assert_eq!(snaps.len(), 3);
    fs::write(&snaps[0].path, b"corrupted-old-snapshot").unwrap();

    // 1. Fail closed (exit 2) on unknown rule, empty pattern, OR when ONE of
    //    multiple `--rule` patterns is a typo!
    for bad in [
        &["--rule", "governance.no_such_rule"][..],
        &["--rule", ""][..],
        &["--rule", "governance.*,roaming.typo"][..],
    ] {
        let (code, out, err) = run_check(&dir, bad);
        assert_eq!(code, Some(2), "{bad:?} must exit 2: {err}");
        assert!(out.is_empty(), "stdout leaked on {bad:?}: {out}");
        assert!(err.contains("--rule"), "stderr: {err}");
    }

    // 2. Predicate-only glob (`--rule governance.channel_*`):
    //    - Loads ONLY the newest snapshot (`predicate_only_newest == true`, `skipped_older_snapshots == 2`)
    //      without touching the corrupted oldest snapshot!
    //    - Evaluates ONLY `governance.channel_auto` and `governance.channel_not_in_effect`!
    let (code_p, out_p, err_p) = run_check(&dir, &["--rule", "governance.channel_*", "--json"]);
    assert_eq!(
        code_p,
        Some(1),
        "channel_not_in_effect is Warn -> exit 1: {err_p}"
    );
    let json_p: Value = serde_json::from_str(&out_p).unwrap();
    assert_eq!(
        json_p["rules_selected"],
        json!([
            "governance.channel_auto",
            "governance.channel_not_in_effect"
        ])
    );
    assert_eq!(
        json_p["rules_evaluated"],
        json!([
            "governance.channel_auto",
            "governance.channel_not_in_effect"
        ])
    );
    assert_eq!(json_p["corpus"]["predicate_only_newest"], json!(true));
    assert_eq!(json_p["corpus"]["skipped_older_snapshots"], json!(2));
    assert_eq!(json_p["corpus"]["unreadable_snapshots"], json!(0));
    assert!(json_p["indeterminate"].as_array().unwrap().is_empty());
    for f in json_p["findings"].as_array().unwrap() {
        let r = f["rule"].as_str().unwrap();
        assert!(
            r == "governance.channel_auto" || r == "governance.channel_not_in_effect",
            "unselected finding leaked: {f}"
        );
    }

    // Human mode prints `newest snapshot ... skipped` and `rules: 2 of 36 selected`.
    let (code_h, out_h, _) = run_check(&dir, &["--rule", "governance.channel_*"]);
    assert_eq!(code_h, Some(1));
    assert!(out_h.contains("2 older snapshot(s) skipped"), "{out_h}");
    assert!(
        out_h.contains("rules: 2 of 36 selected (--rule governance.channel_*)"),
        "{out_h}"
    );
    assert!(!out_h.contains("not evaluated on this log"), "{out_h}");

    // 3. Single rule inside a two-rule helper (`roaming.client_ping_pong` without
    //    `roaming.client_roam_sticky_or_degraded`): only the requested rule may
    //    appear in `indeterminate` / `rules_selected`!
    let (code_r, out_r, err_r) = run_check(&dir, &["--rule", "roaming.client_ping_pong", "--json"]);
    assert_eq!(code_r, Some(0), "Indeterminate alone exits 0: {err_r}");
    let json_r: Value = serde_json::from_str(&out_r).unwrap();
    assert_eq!(
        json_r["rules_selected"],
        json!(["roaming.client_ping_pong"])
    );
    assert_eq!(json_r["corpus"]["unreadable_snapshots"], json!(1));
    let indet_rules: Vec<&str> = json_r["indeterminate"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["rule"].as_str().unwrap())
        .collect();
    assert!(indet_rules.contains(&"roaming.client_ping_pong"));
    assert!(
        !indet_rules.contains(&"roaming.client_roam_sticky_or_degraded"),
        "sibling roaming rule leaked: {indet_rules:?}"
    );

    // 3b. Human `"not evaluated on this log"` denominator reflects `requested_ids`
    //     (`1 of 2`, not `35 of 36`) when a selected rule lacks its surface (`report_hourly_ap`).
    let (_, out_skip, _) = run_check(
        &dir,
        &["--rule", "governance.channel_auto,capacity.ap_retry_share"],
    );
    assert!(
        out_skip.contains("not evaluated on this log (1 of 2): capacity.ap_retry_share"),
        "expected 1-of-2 not-evaluated footer, got:\n{out_skip}"
    );

    // 4. Fallback when the newest snapshot on disk is corrupt during predicate-only
    //    `--rule`: `load_newest` fails, `check` falls back to `load_since_with_progress`,
    //    evaluates against day 1, AND records the unreadable newest archive in
    //    `indeterminate` (`rule: "check"`) so evaluating a stale snapshot is never silent!
    fs::write(&snaps[2].path, b"corrupted-newest-snapshot").unwrap();
    let (code_fb, out_fb, err_fb) =
        run_check(&dir, &["--rule", "governance.channel_auto", "--json"]);
    assert_eq!(
        code_fb,
        Some(0),
        "fallback on corrupt newest failed: {err_fb}"
    );
    let json_fb: Value = serde_json::from_str(&out_fb).unwrap();
    assert_eq!(
        json_fb["rules_evaluated"],
        json!(["governance.channel_auto"])
    );
    assert!(json_fb["corpus"].get("predicate_only_newest").is_none());
    assert_eq!(json_fb["corpus"]["unreadable_snapshots"], json!(2));
    assert_eq!(
        json_fb["indeterminate"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|i| i["rule"] == "check")
            .count(),
        2,
        "corrupt newest snapshot must be disclosed in `indeterminate`: {}",
        json_fb["indeterminate"]
    );

    fs::remove_dir_all(&dir).ok();

    // 5. Pin `--rule governance.channel_not_in_effect` radar corroboration (both
    //    solo AND co-selected with an event rule under `--since 1h` when the radar
    //    event is 6h old!) AND `--rule capacity.neighbor_cci_strong` solo decoding!
    let dir2 = scratch("check-rule-radar-and-neighbor");
    let now_ms: u64 = 1_788_000_000_000;
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:f5:01",
            "name": "attic-ap",
            "type": "uap",
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 52, "ht": "80"}],
            "radio_table_stats": [{
                "name": "wifi1", "radio": "na", "channel": 36, "bw": 80, "state": "RUN",
                "cu_total": 15, "cu_self_rx": 3, "cu_self_tx": 2, "tx_retries_pct": 2.0
            }]
        }]}),
    );
    responses.insert(
        "stat_rogueap".to_string(),
        json!({"data": [{
            "ap_mac": "02:00:00:00:f5:01", "bssid": "aa:11:22:33:44:55", "essid": "Neighbor5G",
            "radio": "na", "channel": 36, "bw": 80, "signal": -62, "age": 30,
            "last_seen": now_ms / 1000 - 30
        }]}),
    );
    let rs = Ruleset::embedded().unwrap();
    let proj = config_projection(&responses, &rs);
    let store2 = SnapshotStore::open(&dir2, "default").unwrap();
    for ts in [now_ms - 1_800_000, now_ms] {
        store2
            .append(
                &Snapshot {
                    schema: SCHEMA,
                    collector: env!("CARGO_PKG_VERSION").into(),
                    controller: ControllerInfo {
                        base_url: "https://192.0.2.1".into(),
                        site_internal_name: "default".into(),
                        version: None,
                    },
                    collected_at_ms: Some(ts),
                    duration_ms: 1,
                    drift_hash: drift_hash(&proj),
                    drift_basis: drift_basis(&rs),
                    withheld: std::collections::BTreeMap::new(),
                    fetches: Vec::new(),
                    responses: responses.clone(),
                },
                &rs,
            )
            .unwrap();
    }
    let events_dir = dir2.join("sites").join("default").join("events");
    fs::create_dir_all(&events_dir).unwrap();
    // Radar event 6 hours ago (inside 24h radar window, outside `--since 1h`!).
    let radar_line = uniscope::events::StreamLine::Event {
        surface: "all".into(),
        synced_at_ms: Some(now_ms),
        id: "evt-radar-6h".into(),
        ts_ms: now_ms - 6 * 3_600_000,
        record: json!({
            "id": "evt-radar-6h",
            "timestamp": now_ms - 6 * 3_600_000,
            "key": "AP_DETECTED_RADAR_V2",
            "parameters": {"DEVICE": {"id": "02:00:00:00:f5:01", "name": "attic-ap"}}
        }),
    };
    fs::write(
        events_dir.join("all.jsonl"),
        format!("{}\n", serde_json::to_string(&radar_line).unwrap()),
    )
    .unwrap();

    // 5a. Solo `--rule governance.channel_not_in_effect` attaches 6h-old radar corroboration!
    let (code_solo, out_solo, err_solo) = run_check(
        &dir2,
        &["--rule", "governance.channel_not_in_effect", "--json"],
    );
    assert_eq!(code_solo, Some(1), "{err_solo}");
    let j_solo: Value = serde_json::from_str(&out_solo).unwrap();
    assert!(
        j_solo["findings"][0]["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "radar event corroboration"),
        "solo --rule governance.channel_not_in_effect must attach radar corroboration: {j_solo}"
    );

    // 5b. Co-selecting an event rule (`dfs_radar_recurring`) with `--since 1h` MUST NOT
    //     strip `governance.channel_not_in_effect`'s 24h radar corroboration!
    let (code_co, out_co, err_co) = run_check(
        &dir2,
        &[
            "--rule",
            "governance.channel_not_in_effect,governance.dfs_radar_recurring",
            "--since",
            "1h",
            "--json",
        ],
    );
    assert_eq!(code_co, Some(1), "{err_co}");
    let j_co: Value = serde_json::from_str(&out_co).unwrap();
    let ch_finding = j_co["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule"] == "governance.channel_not_in_effect")
        .unwrap();
    assert!(
        ch_finding["evidence"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "radar event corroboration"),
        "co-selecting an event rule with --since 1h must not strip 24h radar corroboration: {ch_finding}"
    );

    // 5c. Solo `--rule capacity.neighbor_cci_strong` (without any of the 8 `RADIO_RULES`)
    //     still decodes `radios(responses)` and emits the neighbor CCI finding!
    let (code_cci, out_cci, err_cci) =
        run_check(&dir2, &["--rule", "capacity.neighbor_cci_strong", "--json"]);
    assert_eq!(code_cci, Some(0), "Info finding exits 0: {err_cci}");
    let j_cci: Value = serde_json::from_str(&out_cci).unwrap();
    assert_eq!(j_cci["findings"].as_array().unwrap().len(), 1);
    assert_eq!(j_cci["findings"][0]["rule"], "capacity.neighbor_cci_strong");

    fs::remove_dir_all(&dir2).ok();
}

#[test]
fn check_explain_works_without_log_suggests_matches_and_refuses_conflicts() {
    // 1. Works completely offline with no data-dir / log required.
    let ok = common::uniscope()
        .args(["check", "--explain", "governance.tx_power_band_imbalance"])
        .output()
        .expect("runs");
    assert_eq!(ok.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.starts_with("## `governance.tx_power_band_imbalance`"));
    assert!(stdout.contains("| **\"Equal\" power** |"));

    // 2. Partial rule substring exits 2 with empty stdout and suggests matching rule IDs.
    let partial = common::uniscope()
        .args(["check", "--explain", "tx_power"])
        .output()
        .expect("runs");
    assert_eq!(partial.status.code(), Some(2));
    assert!(partial.stdout.is_empty());
    let perr = String::from_utf8_lossy(&partial.stderr);
    assert!(
        perr.contains("governance.tx_power_auto_or_max")
            && perr.contains("governance.tx_power_band_imbalance"),
        "{perr}"
    );

    // 3. Completely unknown rule exits 2 and points to `--list-rules`.
    let nope = common::uniscope()
        .args(["check", "--explain", "invented.not_a_rule"])
        .output()
        .expect("runs");
    assert_eq!(nope.status.code(), Some(2));
    assert!(nope.stdout.is_empty());
    assert!(String::from_utf8_lossy(&nope.stderr).contains("--list-rules"));

    // 4. Conflicting flags (`--explain ... --json`, `--explain ... --list-rules`) exit 2 cleanly.
    for bad in [
        &["check", "--explain", "governance.channel_auto", "--json"][..],
        &[
            "check",
            "--explain",
            "governance.channel_auto",
            "--list-rules",
        ][..],
        &[
            "check",
            "--explain",
            "governance.channel_auto",
            "--since",
            "7d",
        ][..],
    ] {
        let out = common::uniscope().args(bad).output().expect("runs");
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
        assert!(out.stdout.is_empty(), "{bad:?}");
    }
}
