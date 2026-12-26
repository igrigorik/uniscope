//! Real-binary contract for `history` output and exit status.
//!
//! The library tests prove transition mechanics. These tests cross the seam
//! they cannot: clap -> snapshot loading -> filtering -> human/JSON rendering
//! -> process status. The JSON refusal once bypassed its own guard and exited 0
//! because this seam had no test at all.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use uniscope::log::{
    ControllerInfo, SCHEMA, Snapshot, SnapshotStore, config_projection, drift_basis, drift_hash,
};
use uniscope::ruleset::Ruleset;

mod common;

const T0: u64 = 1_788_000_000_000;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn snapshot(at_ms: Option<u64>, port_name: &str) -> Snapshot {
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "aa:01",
            "type": "usw",
            "name": "sw",
            "port_table": [{"port_idx": 5, "name": port_name}]
        }]}),
    );
    snapshot_from_responses(at_ms, responses)
}

fn snapshot_from_responses(at_ms: Option<u64>, responses: Map<String, Value>) -> Snapshot {
    let rules = Ruleset::embedded().unwrap();
    let projection = config_projection(&responses, &rules);
    Snapshot {
        schema: SCHEMA,
        collector: "history-cli-test".to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: None,
        },
        collected_at_ms: at_ms,
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(&rules),
        withheld: std::collections::BTreeMap::new(),
        fetches: Vec::new(),
        responses,
    }
}

fn store_pair(root: &Path, old: &str, new: &str) {
    let store = SnapshotStore::open(root, "default").unwrap();
    let rules = Ruleset::embedded().unwrap();
    store.append(&snapshot(Some(T0), old), &rules).unwrap();
    store
        .append(&snapshot(Some(T0 + 3_600_000), new), &rules)
        .unwrap();
}

fn run(root: &Path, extra: &[&str]) -> (Option<i32>, String, String) {
    let out = common::uniscope()
        .arg("history")
        .args(extra)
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
fn help_separates_endpoint_net_diff_from_observed_transition_history() {
    let help = |args: &[&str]| {
        let output = common::uniscope().args(args).output().unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let top = help(&["--help"]);
    let bare = help(&[]);
    let diff = help(&["diff", "--help"]);
    let history = help(&["history", "--help"]);

    assert_eq!(
        bare, top,
        "bare `uniscope` and `uniscope --help` must match"
    );
    for expected in [
        "uniscope diff",
        "uniscope history",
        "uniscope <command> --help",
    ] {
        assert!(top.contains(expected), "missing {expected:?}: {top}");
    }
    for expected in [
        "Endpoint net config difference",
        "Blind to intervening states",
        "observed transitions",
        "with attribution",
        "Refuses if the log does not reach",
        "`diff` found no loud change",
        "Exit 1 is report content",
    ] {
        assert!(diff.contains(expected), "missing {expected:?}: {diff}");
    }
    for expected in [
        "Observed config transitions",
        "readable clocked corpus",
        "brackets, coverage",
        "controller-version header context",
        "No attribution",
        "use `diff`",
        "`history` found no moved address",
        "Exit 1 is report content",
    ] {
        assert!(
            history.contains(expected),
            "missing {expected:?}: {history}"
        );
    }
    assert!(!diff.contains("Observed config transitions"), "{diff}");
    assert!(!history.contains("Blind to intervening"), "{history}");
}

#[test]
fn controller_version_observations_are_global_context_not_attribution() {
    let dir = scratch("history-controller-versions");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let rules = Ruleset::embedded().unwrap();
    let hostile_version = "10.5.67\nforged: attributed\u{1b}[31m";
    for (index, version) in [
        Some("10.5.67"),
        Some("10.5.67"),
        None,
        Some("10.5.67"),
        Some("10.6.101"),
        Some(hostile_version),
    ]
    .into_iter()
    .enumerate()
    {
        let mut snapshot = snapshot(Some(T0 + index as u64 * 3_600_000), "Data");
        snapshot.controller.version = version.map(str::to_string);
        store.append(&snapshot, &rules).unwrap();
    }

    let (code, stdout, stderr) = run(&dir, &["--json"]);
    assert_eq!(
        code,
        Some(0),
        "version context changed exit status: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["schema"], 3);
    assert_eq!(report["moved"], 0);
    let runs = report["controller_version_observation_runs"]
        .as_array()
        .expect("schema 3 always emits version observation runs");
    assert_eq!(runs.len(), 5, "{runs:#?}");
    assert_eq!(runs[0]["recorded_version"], "10.5.67");
    assert_eq!(runs[0]["snapshot_count"], 2);
    assert_eq!(runs[0]["first_snapshot_ms"], T0);
    assert_eq!(runs[0]["last_snapshot_ms"], T0 + 3_600_000);
    assert!(
        runs[1]
            .as_object()
            .unwrap()
            .contains_key("recorded_version")
            && runs[1]["recorded_version"].is_null(),
        "absence must serialize as explicit null: {runs:#?}"
    );
    assert_eq!(runs[2]["recorded_version"], "10.5.67");
    assert_eq!(runs[3]["recorded_version"], "10.6.101");
    assert_eq!(runs[4]["recorded_version"], hostile_version);
    assert_eq!(
        runs.iter()
            .map(|run| run["snapshot_count"].as_u64().unwrap())
            .sum::<u64>(),
        report["snapshots"].as_u64().unwrap()
    );

    let address = "stat_device[sw].port_table[5].name";
    let (code, filtered, stderr) = run(&dir, &[address, "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let filtered: Value = serde_json::from_str(&filtered).unwrap();
    assert_eq!(
        filtered["controller_version_observation_runs"],
        report["controller_version_observation_runs"],
        "an address filter changed corpus-scoped version context"
    );

    let (code, human, stderr) = run(&dir, &[]);
    assert_eq!(code, Some(0), "{stderr}");
    for expected in [
        "controller application version observations",
        "snapshot-header context, not attribution",
        "not recorded (unknown, not unchanged)",
        "Adjacent rows show only what their endpoint snapshots recorded. They do not locate an upgrade, prove continuity between samples, or attribute configuration transitions.",
        r#"10.5.67\nforged: attributed\u{1b}[31m"#,
    ] {
        assert!(human.contains(expected), "missing {expected:?}: {human}");
    }
    assert!(
        !human.contains(hostile_version) && !human.contains('\u{1b}'),
        "controller-supplied version reached the terminal unescaped: {human:?}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn nonexistent_filter_refuses_in_human_and_json_modes() {
    let dir = scratch("history-refusal");
    store_pair(&dir, "Data", "Uplink");

    for args in [
        vec!["stat_device[sw].definitely_not_real"],
        vec!["stat_device[sw].definitely_not_real", "--json"],
    ] {
        let (code, stdout, stderr) = run(&dir, &args);
        assert_eq!(code, Some(2), "a nonexistent filter ran: {stderr}");
        assert!(stdout.is_empty(), "refusal leaked success output: {stdout}");
        assert!(stderr.contains("REFUSED"), "{stderr}");
        assert!(stderr.contains("matched none"), "{stderr}");
    }

    // Control: the validator is not rejecting every filter.
    let (code, _, stderr) = run(&dir, &["stat_device[sw].type"]);
    assert_eq!(code, Some(0), "a stable real address was refused: {stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stable_and_moved_filters_have_human_json_parity() {
    let dir = scratch("history-parity");
    store_pair(&dir, "Data", "Uplink");
    let stable = "stat_device[sw].type";
    let stable_with_key = "stat_device[sw].type  (aa:01)";
    let moved = "stat_device[sw].port_table[5].name";
    let moved_with_key = "stat_device[sw].port_table[5].name  (aa:01)";

    let (code, stdout, stderr) = run(&dir, &["--json"]);
    assert_eq!(
        code,
        Some(1),
        "unfiltered moved history must report: {stderr}"
    );
    let unfiltered: Value = serde_json::from_str(&stdout).unwrap();
    assert!(unfiltered["filter"].is_null());
    assert_eq!(unfiltered["moved_matched"], 1);

    let (code, stdout, stderr) = run(&dir, &[stable]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(
        stdout.contains("matches 0 moved, 1 unchanged across comparisons, 0 baseline-only"),
        "{stdout}"
    );
    assert!(stdout.contains(stable), "{stdout}");

    // Stable output also prints a key. Its complete spelling must round-trip,
    // not only the moved-address form below.
    let (code, stdout, stderr) = run(&dir, &[stable_with_key, "--json"]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).expect("stable output is JSON");
    assert_eq!(report["schema"], 3);
    assert_eq!(report["filter"], stable_with_key);
    assert_eq!(report["moved"], 1, "global moved count became filter-local");
    assert_eq!(report["moved_matched"], 0);
    assert_eq!(report["stable_matched"], 1);
    assert_eq!(report["baseline_matched"], 0);
    assert_eq!(report["baselines"].as_array().unwrap().len(), 0);
    assert_eq!(report["addresses"].as_array().unwrap().len(), 0);
    assert_eq!(report["stable"][0]["address"], stable);
    assert_eq!(report["stable"][0]["entity_key"], "aa:01");
    assert_eq!(report["stable"][0]["observed_snapshots"], 2);
    assert_eq!(report["stable"][0]["first_observed_ms"], T0);
    assert_eq!(report["stable"][0]["last_observed_ms"], T0 + 3_600_000);
    assert_eq!(
        report["stable"][0]["longest_observation_interval_ms"],
        3_600_000
    );

    let (code, stdout, stderr) = run(&dir, &[moved]);
    assert_eq!(
        code,
        Some(1),
        "a moved address must use report status 1: {stderr}"
    );
    assert!(
        stdout.contains("matches 1 moved, 0 unchanged across comparisons, 0 baseline-only"),
        "{stdout}"
    );
    assert!(
        stdout.contains("Data") && stdout.contains("Uplink"),
        "{stdout}"
    );

    // The complete address as printed, including its stable key, must paste
    // back into machine mode. This was the third regression of that round trip.
    let (code, stdout, stderr) = run(&dir, &[moved_with_key, "--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).expect("moved output is JSON");
    assert_eq!(report["filter"], moved_with_key);
    assert_eq!(report["moved"], 1);
    assert_eq!(report["moved_matched"], 1);
    assert_eq!(report["stable_matched"], 0);
    assert_eq!(report["baseline_matched"], 0);
    assert_eq!(report["addresses"].as_array().unwrap().len(), 1);
    assert_eq!(report["addresses"][0]["address"], moved);
    assert_eq!(report["addresses"][0]["entity_key"], "aa:01");
    assert_eq!(report["addresses"][0]["transitions"][0]["from"], "Data");
    assert_eq!(report["addresses"][0]["transitions"][0]["to"], "Uplink");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn gap_spanning_results_disclose_per_address_coverage() {
    let rules = Ruleset::embedded().unwrap();
    let changed_dir = scratch("history-gap-changed");
    let changed_store = SnapshotStore::open(&changed_dir, "default").unwrap();
    changed_store
        .append(&snapshot(Some(T0), "Data"), &rules)
        .unwrap();
    changed_store
        .append(
            &snapshot_from_responses(Some(T0 + 3_600_000), Map::new()),
            &rules,
        )
        .unwrap();
    changed_store
        .append(&snapshot(Some(T0 + 7_200_000), "Uplink"), &rules)
        .unwrap();

    let address = "stat_device[sw].port_table[5].name";
    let (code, stdout, stderr) = run(&changed_dir, &[address, "--json"]);
    assert_eq!(
        code,
        Some(1),
        "gap-spanning change was not reported: {stderr}"
    );
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["schema"], 3);
    assert_eq!(
        report["addresses"][0]["transitions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let transition = &report["addresses"][0]["transitions"][0];
    assert_eq!(transition["after_ms"], T0);
    assert_eq!(transition["before_ms"], T0 + 7_200_000);
    assert_eq!(transition["intervening_unobserved_snapshots"], 1);

    let (code, stdout, stderr) = run(&changed_dir, &[address]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(
        stdout.contains("1 intervening snapshot did not carry this address"),
        "human mode hid the coverage lapse: {stdout}"
    );

    let stable_dir = scratch("history-gap-stable");
    let stable_store = SnapshotStore::open(&stable_dir, "default").unwrap();
    stable_store
        .append(&snapshot(Some(T0), "Data"), &rules)
        .unwrap();
    stable_store
        .append(
            &snapshot_from_responses(Some(T0 + 3_600_000), Map::new()),
            &rules,
        )
        .unwrap();
    stable_store
        .append(&snapshot(Some(T0 + 7_200_000), "Data"), &rules)
        .unwrap();

    let (code, stdout, stderr) = run(&stable_dir, &[address, "--json"]);
    assert_eq!(code, Some(0), "equal return was not stable: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["snapshots"], 3);
    assert_eq!(report["stable"][0]["observed_snapshots"], 2);
    assert_eq!(report["stable"][0]["first_observed_ms"], T0);
    assert_eq!(report["stable"][0]["last_observed_ms"], T0 + 7_200_000);
    assert_eq!(
        report["stable"][0]["longest_observation_interval_ms"],
        7_200_000
    );

    let (code, stdout, stderr) = run(&stable_dir, &[address]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("observed in 2 of 3 snapshots"), "{stdout}");
    assert!(stdout.contains("coverage incomplete"), "{stdout}");
    assert!(!stdout.contains("across all 3 snapshots"), "{stdout}");

    std::fs::remove_dir_all(&changed_dir).ok();
    std::fs::remove_dir_all(&stable_dir).ok();
}

#[test]
fn baselines_and_trailing_lapses_remain_filterable_without_claiming_stability() {
    let rules = Ruleset::embedded().unwrap();
    let address = "stat_device[sw].port_table[5].name";

    let baseline_dir = scratch("history-baseline");
    let baseline_store = SnapshotStore::open(&baseline_dir, "default").unwrap();
    baseline_store
        .append(&snapshot_from_responses(Some(T0), Map::new()), &rules)
        .unwrap();
    baseline_store
        .append(&snapshot(Some(T0 + 3_600_000), "Data"), &rules)
        .unwrap();

    let (code, stdout, stderr) = run(&baseline_dir, &[address, "--json"]);
    assert_eq!(code, Some(0), "a baseline was refused: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["moved_matched"], 0);
    assert_eq!(report["stable_matched"], 0);
    assert_eq!(report["baseline_matched"], 1);
    assert_eq!(report["stable"].as_array().unwrap().len(), 0);
    assert_eq!(report["baselines"][0]["address"], address);
    assert_eq!(report["baselines"][0]["observed_snapshots"], 1);
    assert!(report["baselines"][0]["longest_observation_interval_ms"].is_null());

    let (code, stdout, stderr) = run(&baseline_dir, &[address]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("1 baseline-only"), "{stdout}");
    assert!(
        stdout.contains("baseline only — no comparison available"),
        "{stdout}"
    );
    assert!(!stdout.contains("never observed to differ"), "{stdout}");

    let trailing_dir = scratch("history-trailing-gap");
    let trailing_store = SnapshotStore::open(&trailing_dir, "default").unwrap();
    trailing_store
        .append(&snapshot(Some(T0), "Data"), &rules)
        .unwrap();
    trailing_store
        .append(&snapshot(Some(T0 + 3_600_000), "Data"), &rules)
        .unwrap();
    trailing_store
        .append(
            &snapshot_from_responses(Some(T0 + 7_200_000), Map::new()),
            &rules,
        )
        .unwrap();

    let (code, stdout, stderr) = run(&trailing_dir, &[address, "--json"]);
    assert_eq!(code, Some(0), "trailing lapse caused refusal: {stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["stable_matched"], 1);
    assert_eq!(report["baseline_matched"], 0);
    assert_eq!(report["stable"][0]["observed_snapshots"], 2);
    assert_eq!(report["stable"][0]["last_observed_ms"], T0 + 3_600_000);
    assert_eq!(report["snapshots"], 3);

    let (code, stdout, stderr) = run(&trailing_dir, &[address]);
    assert_eq!(code, Some(0), "{stderr}");
    assert!(stdout.contains("observed in 2 of 3 snapshots"), "{stdout}");
    assert!(stdout.contains("coverage incomplete"), "{stdout}");

    std::fs::remove_dir_all(&baseline_dir).ok();
    std::fs::remove_dir_all(&trailing_dir).ok();
}

#[test]
fn history_requires_two_clocked_snapshots_and_counts_clockless_ones() {
    let dir = scratch("history-clocks");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let rules = Ruleset::embedded().unwrap();
    store.append(&snapshot(Some(T0), "Data"), &rules).unwrap();
    store.append(&snapshot(None, "ignored"), &rules).unwrap();

    let (code, stdout, stderr) = run(&dir, &["--json"]);
    assert_eq!(code, Some(2));
    assert!(stdout.is_empty());
    assert!(stderr.contains("at least 2 clock-carrying"), "{stderr}");

    store
        .append(&snapshot(Some(T0 + 3_600_000), "Uplink"), &rules)
        .unwrap();
    let (code, stdout, stderr) = run(&dir, &["--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["clockless_skipped"], 1);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn human_render_does_not_slice_through_a_multibyte_value() {
    let dir = scratch("history-unicode");
    // serde_json adds an opening quote, so byte 29 lands inside this emoji.
    let old = format!("{}😀suffix", "a".repeat(27));
    store_pair(&dir, &old, "short");

    let (code, stdout, stderr) = run(&dir, &["stat_device[sw].port_table[5].name"]);
    assert_eq!(code, Some(1), "history panicked or refused: {stderr}");
    assert!(
        stdout.contains('…'),
        "the long value was not rendered: {stdout}"
    );
    assert!(!stderr.contains("panicked"), "{stderr}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn history_and_predict_honor_explicit_config_overlay() {
    let dir = scratch("config-overlay");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let rules = Ruleset::embedded().unwrap();

    let make_snap = |at_ms: u64, contact: &str| {
        let mut responses = Map::new();
        responses.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "aa:01",
                "type": "usw",
                "name": "sw",
                "snmp_contact": contact
            }]}),
        );
        responses.insert(
            "report_hourly_ap".to_string(),
            json!({"data": [{
                "ap": "aa:01",
                "time": at_ms - 3_600_000,
                "wifi_tx_attempts": 1000.0,
                "tx_retries": 50.0
            }]}),
        );
        snapshot_from_responses(Some(at_ms), responses)
    };
    store.append(&make_snap(T0, "old"), &rules).unwrap();
    store
        .append(&make_snap(T0 + 3_600_000, "new"), &rules)
        .unwrap();

    // Baseline without --config: snmp_contact is watched config.
    let (code, stdout, stderr) = run(&dir, &["--json"]);
    assert_eq!(code, Some(1), "{stderr}");
    assert!(stdout.contains("snmp_contact"), "{stdout}");

    let overlay = dir.join("overlay.toml");
    std::fs::write(
        &overlay,
        "[classify.stat_device]\nalso_telemetry = [\"snmp_contact\"]\n",
    )
    .unwrap();

    // With --config classifying snmp_contact as telemetry, history sees no movement.
    let (code, stdout, stderr) = run(&dir, &["--json", "--config", overlay.to_str().unwrap()]);
    assert_eq!(code, Some(0), "{stderr}");
    let report: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(report["moved"], 0);

    // predict without --config allows claiming snmp_contact; with --config it refuses.
    let run_predict = |extra: &[&str]| {
        let out = common::uniscope()
            .args([
                "predict",
                "--dry-run",
                "--json",
                "--data-dir",
                dir.to_str().unwrap(),
                "--hypothesis",
                "testing config overlay",
                "--claim-surface",
                "stat_device",
                "--claim-path",
                "snmp_contact",
                "--expect-metric",
                "ap.tx_retry_pct",
                "--expect-subject",
                "aa:01",
                "--expect-stat",
                "median",
                "--expect-below",
                "10",
                "--expect-min-samples",
                "1",
                "--by",
                "24h",
            ])
            .args(extra)
            .output()
            .expect("binary runs");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    };
    let (code, stderr) = run_predict(&[]);
    assert_eq!(code, Some(0), "{stderr}");
    let (code, stderr) = run_predict(&["--config", overlay.to_str().unwrap()]);
    assert_eq!(code, Some(2), "{stderr}");
    assert!(stderr.contains("REFUSED"), "{stderr}");

    // Unparseable overlay is refused with exit 2 by both verbs.
    let bad = dir.join("bad.toml");
    std::fs::write(&bad, "[classify.stat_device\nnot valid toml").unwrap();
    let (code, _, _) = run(&dir, &["--config", bad.to_str().unwrap()]);
    assert_eq!(code, Some(2));
    let (code, _) = run_predict(&["--config", bad.to_str().unwrap()]);
    assert_eq!(code, Some(2));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn read_only_verbs_never_create_snapshots_directory() {
    let dir = scratch("readonly-no-mkdir");
    let site_dir = dir.join("sites").join("default");
    std::fs::create_dir_all(&site_dir).unwrap();
    let snapshots_dir = site_dir.join("snapshots");
    assert!(!snapshots_dir.exists());

    let invocations: &[&[&str]] = &[
        &["check"],
        &["diff"],
        &["history"],
        &["series"],
        &["grade"],
        &["prune"],
        &["prune", "--json"],
        &[
            "predict",
            "--dry-run",
            "--hypothesis",
            "h",
            "--expect-metric",
            "ap.tx_retry_pct",
            "--expect-subject",
            "aa:01",
            "--expect-stat",
            "median",
            "--expect-below",
            "10",
            "--expect-min-samples",
            "1",
            "--by",
            "24h",
        ],
    ];
    for args in invocations {
        let _ = common::uniscope()
            .args(*args)
            .arg("--data-dir")
            .arg(&dir)
            .output()
            .expect("binary runs");
        assert!(
            !snapshots_dir.exists(),
            "read verb {args:?} created snapshots/ on disk"
        );
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn collect_exits_two_on_bad_cli_arguments() {
    let dir = scratch("collect-exit2");
    let bad_cfg = dir.join("bad.toml");
    std::fs::write(&bad_cfg, "not valid = [toml").unwrap();

    let run_collect = |args: &[&str]| {
        common::uniscope()
            .arg("collect")
            .args(args)
            .output()
            .expect("binary runs")
            .status
            .code()
    };

    // No mode flags (--snapshot / --events / --backfill).
    assert_eq!(run_collect(&["--controller", "https://192.0.2.1"]), Some(2));
    // Invalid URL.
    assert_eq!(
        run_collect(&["--snapshot", "--controller", "not-a-url"]),
        Some(2)
    );
    // Unparseable ruleset.
    assert_eq!(
        run_collect(&[
            "--snapshot",
            "--controller",
            "https://192.0.2.1",
            "--config",
            bad_cfg.to_str().unwrap(),
        ]),
        Some(2)
    );
    // --platform classic with --timeout-secs 0 refuses with exit 2.
    assert_eq!(
        run_collect(&[
            "--snapshot",
            "--controller",
            "https://192.0.2.1",
            "--platform",
            "classic",
            "--timeout-secs",
            "0",
        ]),
        Some(2)
    );
    // --client-events with an invalid MAC refuses with exit 2.
    assert_eq!(
        run_collect(&[
            "--controller",
            "https://192.0.2.1",
            "--client-events",
            "not-a-mac",
        ]),
        Some(2)
    );

    // Plaintext http:// refuses with exit 2 unless --allow-insecure-http is passed.
    // Target a closed loopback port with a dummy key and 1s timeout so a gate
    // regression fails in milliseconds rather than hanging on RFC 5737 blackhole IPs.
    let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let http_out = common::uniscope()
        .args([
            "collect",
            "--snapshot",
            "--controller",
            &format!("http://{closed_port}"),
            "--timeout-secs",
            "1",
            "--data-dir",
            dir.to_str().unwrap(),
        ])
        .env("UNIFI_API_KEY", "test-key")
        .output()
        .expect("binary runs");
    assert_eq!(http_out.status.code(), Some(2));
    let http_stderr = String::from_utf8_lossy(&http_out.stderr);
    assert!(
        http_stderr.contains("--allow-insecure-http"),
        "expected refusal mentioning --allow-insecure-http, got: {http_stderr}"
    );

    // Non-http/https schemes are always rejected with exit 2, even with --allow-insecure-http.
    let ftp_out = common::uniscope()
        .args([
            "collect",
            "--snapshot",
            "--controller",
            "ftp://127.0.0.1:1",
            "--timeout-secs",
            "1",
            "--allow-insecure-http",
            "--data-dir",
            dir.to_str().unwrap(),
        ])
        .env("UNIFI_API_KEY", "test-key")
        .output()
        .expect("binary runs");
    assert_eq!(ftp_out.status.code(), Some(2));

    // Positive control (rule 2a): http:// WITH --allow-insecure-http proceeds
    // past scheme validation and prints the honest plaintext TLS banner rather
    // than falsely printing `tls: verify`.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        if let Ok((mut stream, _)) = listener.accept() {
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let _ = stream.write_all(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
            let _ = stream.flush();
        }
    });
    let allow_http_out = common::uniscope()
        .args([
            "collect",
            "--snapshot",
            "--controller",
            &format!("http://{addr}"),
            "--allow-insecure-http",
            "--data-dir",
            dir.to_str().unwrap(),
        ])
        .env("UNIFI_API_KEY", "test-key")
        .output()
        .expect("binary runs");
    let allow_stderr = String::from_utf8_lossy(&allow_http_out.stderr);
    assert_ne!(
        allow_http_out.status.code(),
        Some(2),
        "http:// with --allow-insecure-http should not exit 2: {allow_stderr}"
    );
    assert!(
        allow_stderr.contains("tls: none (plaintext http — --allow-insecure-http)"),
        "expected plaintext TLS banner, got: {allow_stderr}"
    );
    assert!(
        !allow_stderr.contains("tls: verify"),
        "plaintext http must not claim tls: verify: {allow_stderr}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn history_since_excludes_older_snapshots_and_reports_window_in_both_modes() {
    let dir = scratch("history-since");
    let store = SnapshotStore::open(&dir, "default").unwrap();
    let rules = Ruleset::embedded().unwrap();
    let day = 86_400_000u64;

    // Day 0 -> Day 1: old transition ("Old" -> "Mid"), older than `--since 7d`.
    // Day 10 -> Day 11: recent transition ("Mid" -> "New"), inside `--since 7d`.
    store.append(&snapshot(Some(T0), "Old"), &rules).unwrap();
    store
        .append(&snapshot(Some(T0 + day), "Mid"), &rules)
        .unwrap();
    store
        .append(&snapshot(Some(T0 + 10 * day), "Mid"), &rules)
        .unwrap();
    store
        .append(&snapshot(Some(T0 + 11 * day), "New"), &rules)
        .unwrap();

    // Full history (no --since): sees all 4 snapshots, 2 transitions, omits `since_ms`.
    let (code_all, out_all, err_all) = run(&dir, &["--json"]);
    assert_eq!(code_all, Some(1), "stderr: {err_all}");
    let json_all: Value = serde_json::from_str(&out_all).unwrap();
    assert_eq!(json_all["snapshots"], 4);
    assert!(json_all.get("since_ms").is_none());
    assert!(json_all.get("excluded_before_since").is_none());
    assert_eq!(
        json_all["addresses"][0]["transitions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // `--since 7d`: excludes the 2 old snapshots, sees only "Mid" -> "New" (1 transition).
    let (code_since, out_since, err_since) = run(&dir, &["--since", "7d", "--json"]);
    assert_eq!(code_since, Some(1), "stderr: {err_since}");
    let json_since: Value = serde_json::from_str(&out_since).unwrap();
    assert_eq!(json_since["snapshots"], 2);
    assert_eq!(json_since["since_ms"], 7 * day);
    assert_eq!(json_since["excluded_before_since"], 2);
    let trs = json_since["addresses"][0]["transitions"]
        .as_array()
        .unwrap();
    assert_eq!(trs.len(), 1);
    assert_eq!(trs[0]["from"], json!("Mid"));
    assert_eq!(trs[0]["to"], json!("New"));

    // Human mode prints the `window: --since 7d` line.
    let (code_h, out_h, _) = run(&dir, &["--since", "7d"]);
    assert_eq!(code_h, Some(1));
    assert!(
        out_h.contains("window: --since 7d  ·  2 older snapshot(s) excluded"),
        "missing window header: {out_h}"
    );

    // `--since 1h` matches only 1 snapshot -> refuses with exit 2 naming `--since`.
    let (code_short, _, err_short) = run(&dir, &["--since", "1h"]);
    assert_eq!(code_short, Some(2));
    assert!(err_short.contains("--since"), "stderr: {err_short}");

    // Bad `--since` syntax exits 2.
    let (code_bad, _, _) = run(&dir, &["--since", "30m"]);
    assert_eq!(code_bad, Some(2));

    std::fs::remove_dir_all(&dir).ok();
}
