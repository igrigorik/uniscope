//! Integration contract for `uniscope prune` and `[retention]` defaults (I31).

use std::fs;
use std::path::Path;

use serde_json::{Map, Value, json};
use uniscope::log::{
    ControllerInfo, SCHEMA, SiteLock, Snapshot, SnapshotStore, config_projection, drift_basis,
    drift_hash,
};
use uniscope::ruleset::Ruleset;

mod common;

const AP: &str = "02:00:00:00:00:01";
const HR: u64 = 3_600_000;
const DAY: u64 = 24 * HR;
const T0: u64 = 1_750_000_000_000;

fn append_snap(
    store: &SnapshotStore,
    at_ms: Option<u64>,
    channel: u64,
    version: Option<&str>,
    hourly_rows: Vec<Value>,
    ruleset: &Ruleset,
) {
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": AP,
            "type": "uap",
            "name": "Office AP",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": channel}]
        }]}),
    );
    if !hourly_rows.is_empty() {
        responses.insert("report_hourly_ap".to_string(), json!({"data": hourly_rows}));
    }
    let projection = config_projection(&responses, ruleset);
    let snap = Snapshot {
        schema: SCHEMA,
        collector: "prune-cli-test".to_string(),
        controller: ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: version.map(str::to_string),
        },
        collected_at_ms: at_ms,
        duration_ms: 1,
        drift_hash: drift_hash(&projection),
        drift_basis: drift_basis(ruleset),
        withheld: std::collections::BTreeMap::new(),
        fetches: Vec::new(),
        responses,
    };
    store.append(&snap, ruleset).unwrap();
}

fn run_prune(root: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let out = common::uniscope()
        .arg("prune")
        .arg("--data-dir")
        .arg(root)
        .args(args)
        .output()
        .expect("binary runs");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

#[test]
fn dry_run_apply_config_retention_floor_and_evidence_preservation() {
    let root = common::unique_scratch("prune-dry-apply");
    let ruleset = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&root, "default").unwrap();

    // Days 0, 1, 2, 10, 11 plus one clockless snapshot, one corrupt snapshot,
    // and one `.tmp-` torn-write anomaly.
    for d in [0u64, 1, 2, 10, 11] {
        append_snap(
            &store,
            Some(T0 + d * DAY),
            6,
            Some("10.0"),
            Vec::new(),
            &ruleset,
        );
    }
    append_snap(&store, None, 6, Some("10.0"), Vec::new(), &ruleset);

    let snaps_dir = root.join("sites").join("default").join("snapshots");
    let corrupt_path = snaps_dir.join("2025-01-01T00-00-00Z-deadbeefcafe.json.zst");
    fs::write(&corrupt_path, b"not valid zstd").unwrap();
    let tmp_path = snaps_dir.join(".tmp-999-1-deadbeefcafe");
    fs::write(&tmp_path, b"partial").unwrap();

    let cfg_path = root.join("retention.toml");
    fs::write(&cfg_path, "[retention]\nsnapshots = \"7d\"\n").unwrap();

    // 1. Dry-run honors `[retention].snapshots = "7d"` without deleting anything.
    let (code, stdout, stderr) =
        run_prune(&root, &["--config", cfg_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let dry: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dry["applied"], false);
    assert_eq!(dry["snapshots"]["retention"], "7d");
    assert_eq!(dry["snapshots"]["total_clocked"], 5);
    assert_eq!(dry["snapshots"]["eligible_to_delete"], 3); // days 0, 1, 2
    assert_eq!(dry["snapshots"]["deleted"], 0);
    let planned_bytes = dry["snapshots"]["bytes"].as_u64().unwrap();
    assert!(planned_bytes > 0, "eligible bytes must be non-zero");
    assert_eq!(dry["snapshots"]["bytes_deleted"], 0);
    assert_eq!(dry["snapshots"]["kept_within_window"], 2); // days 10, 11
    assert_eq!(dry["snapshots"]["clockless_kept"], 1);
    assert_eq!(dry["snapshots"]["unreadable_kept"], 1);
    assert_eq!(dry["snapshots"]["anomalies_kept"], 1);

    let before_listing = store.list().unwrap();
    assert_eq!(before_listing.snapshots.len(), 7); // 5 clocked + 1 clockless + 1 corrupt

    // 2. `--apply` deletes only the 3 eligible clocked snapshots and keeps
    //    clockless, corrupt, and `.tmp-` evidence untouched; `index.json` stays synced.
    let (code, stdout, stderr) = run_prune(
        &root,
        &["--config", cfg_path.to_str().unwrap(), "--apply", "--json"],
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let applied: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(applied["applied"], true);
    assert_eq!(applied["snapshots"]["deleted"], 3);
    assert_eq!(applied["snapshots"]["bytes_deleted"], json!(planned_bytes));

    let after_listing = store.list().unwrap();
    assert_eq!(after_listing.snapshots.len(), 4); // days 10, 11 + clockless + corrupt
    assert_eq!(after_listing.anomalies.len(), 1);
    assert!(
        corrupt_path.exists(),
        "corrupt snapshot must never be deleted"
    );
    assert!(
        tmp_path.exists(),
        "torn-write .tmp file must never be deleted"
    );

    let index_bytes = fs::read(snaps_dir.join("index.json")).unwrap();
    let index_val: Value = serde_json::from_slice(&index_bytes).unwrap();
    assert_eq!(
        index_val["entries"].as_array().unwrap().len(),
        3,
        "index.json must retain the 2 clocked + 1 clockless valid snapshots"
    );

    // 3. Even with `--older-than 1h` (shorter than the 24h spacing between days 10 and 11),
    //    the 2-snapshot floor protects day 10 so `diff` and `history` keep working.
    let (code, stdout, stderr) = run_prune(&root, &["--older-than", "1h", "--apply", "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let floor_json: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(floor_json["snapshots"]["deleted"], 0);
    assert_eq!(floor_json["snapshots"]["protected_min_floor"], 1);

    // 4. Bad `--older-than` values fail closed with exit 2.
    for bad in ["0d", "0h", "30m", "forever"] {
        let (code, _, stderr) = run_prune(&root, &["--older-than", bad]);
        assert_eq!(code, Some(2), "{bad} must exit 2: {stderr}");
    }

    fs::remove_dir_all(&root).ok();
}

#[test]
fn prune_preserves_settled_ledger_verdicts_and_refuses_corrupt_ledger() {
    let root = common::unique_scratch("prune-ledger");
    let ruleset = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&root, "default").unwrap();

    // Old snapshots before the experiment (days 0, 1) -> should be pruned.
    append_snap(&store, Some(T0), 11, Some("10.0"), Vec::new(), &ruleset);
    append_snap(
        &store,
        Some(T0 + DAY),
        11,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );

    // Experiment baseline at day 5.
    let exp_t = T0 + 5 * DAY;
    append_snap(
        &store,
        Some(exp_t),
        11,
        Some("10.0"),
        vec![
            json!({"ap": AP, "time": exp_t - 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0}),
            json!({"ap": AP, "time": exp_t - HR, "wifi_tx_attempts": 1000.0, "tx_retries": 200.0}),
        ],
        &ruleset,
    );

    // Record prediction at `exp_t` with 6h deadline.
    let pred_out = common::uniscope()
        .args([
            "predict",
            "--json",
            "--data-dir",
            root.to_str().unwrap(),
            "--hypothesis",
            "pinning ch 11 -> 6 drops retries below 15%",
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
    assert_eq!(pred_out.status.code(), Some(0));
    let pred_id = serde_json::from_slice::<Value>(&pred_out.stdout).unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Change lands at exp_t + 1h; post-deadline settled buckets at exp_t + 10h.
    append_snap(
        &store,
        Some(exp_t + HR),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(exp_t + 10 * HR),
        6,
        Some("10.0"),
        vec![
            json!({"ap": AP, "time": exp_t + 2 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 60.0}),
            json!({"ap": AP, "time": exp_t + 3 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 60.0}),
            json!({"ap": AP, "time": exp_t + 4 * HR, "wifi_tx_attempts": 1000.0, "tx_retries": 60.0}),
        ],
        &ruleset,
    );

    // Post-experiment snapshots outside the 26h settle window (day 10) + recent anchor (day 400 & 401).
    append_snap(
        &store,
        Some(T0 + 10 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 400 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 401 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );

    let grade_before = common::uniscope()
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
    assert_eq!(grade_before.status.code(), Some(0));
    let before_json: Value = serde_json::from_slice(&grade_before.stdout).unwrap();
    assert_eq!(before_json["shown"][0]["verdict"], "confirmed");
    assert_eq!(
        before_json["shown"][0]["claim_verification"]["status"],
        "observed"
    );

    // Prune older than 7d: deletes days 0, 1, and 10, while protecting the 3 experiment snapshots!
    let (code, stdout, stderr) = run_prune(&root, &["--older-than", "7d", "--apply", "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let pruned: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(pruned["snapshots"]["deleted"], 3);
    assert_eq!(pruned["snapshots"]["protected_ledger"], 3);

    // Re-running `grade` after `prune --apply` yields the exact same verdict and claim verification!
    let grade_after = common::uniscope()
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
    assert_eq!(grade_after.status.code(), Some(0));
    let after_json: Value = serde_json::from_slice(&grade_after.stdout).unwrap();
    assert_eq!(after_json["shown"][0]["verdict"], "confirmed");
    assert_eq!(
        after_json["shown"][0]["claim_verification"]["status"],
        "observed"
    );
    assert_eq!(
        after_json["shown"][0]["samples"],
        before_json["shown"][0]["samples"]
    );

    // Corrupting ledger.jsonl causes `prune` to refuse (exit 2) unless `--allow-ledger-loss` is given.
    let ledger_path = root.join("sites").join("default").join("ledger.jsonl");
    let mut raw = fs::read_to_string(&ledger_path).unwrap();
    raw.push_str("{corrupt-line\n");
    fs::write(&ledger_path, raw).unwrap();

    let (code, _, stderr) = run_prune(&root, &["--older-than", "7d"]);
    assert_eq!(code, Some(2), "corrupt ledger must exit 2");
    assert!(stderr.contains("--allow-ledger-loss"), "stderr: {stderr}");

    let (code, stdout, stderr) = run_prune(
        &root,
        &[
            "--older-than",
            "7d",
            "--allow-ledger-loss",
            "--apply",
            "--json",
        ],
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let forced: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(forced["snapshots"]["deleted"], 3);

    fs::remove_dir_all(&root).ok();
}

#[test]
fn prune_keep_transitions_preserves_config_and_version_milestones() {
    let root = common::unique_scratch("prune-transitions");
    let ruleset = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&root, "default").unwrap();

    // Day 0 (origin, ch 11), day 1 (ch 11 -> delete), day 2 (ch 11) -> day 3 (ch 6),
    // day 4 (ch 6, v10.0) -> day 5 (ch 6, v10.1), day 6 (ch 6, v10.1 -> delete),
    // day 100 & day 101 (within 7d window).
    append_snap(&store, Some(T0), 11, Some("10.0"), Vec::new(), &ruleset);
    append_snap(
        &store,
        Some(T0 + DAY),
        11,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 2 * DAY),
        11,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 3 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 4 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 5 * DAY),
        6,
        Some("10.1"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 6 * DAY),
        6,
        Some("10.1"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 100 * DAY),
        6,
        Some("10.1"),
        Vec::new(),
        &ruleset,
    );
    append_snap(
        &store,
        Some(T0 + 101 * DAY),
        6,
        Some("10.1"),
        Vec::new(),
        &ruleset,
    );

    let (code, stdout, stderr) = run_prune(
        &root,
        &[
            "--older-than",
            "7d",
            "--keep-transitions",
            "--apply",
            "--json",
        ],
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(out["snapshots"]["deleted"], 2); // days 1 and 6
    assert_eq!(out["snapshots"]["protected_transitions"], 5); // days 0, 2, 3, 4, 5

    // Verify `history` still sees the ch 11 -> 6 transition and the controller version transition!
    let hist_out = common::uniscope()
        .args(["history", "--json", "--data-dir", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(hist_out.status.code(), Some(1));
    let hist_json: Value = serde_json::from_slice(&hist_out.stdout).unwrap();
    assert_eq!(
        hist_json["controller_version_observation_runs"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(hist_json["addresses"].as_array().unwrap().iter().any(|a| {
        a["address"]
            .as_str()
            .unwrap()
            .contains("radio_table[wifi0].channel")
    }));

    fs::remove_dir_all(&root).ok();
}

#[test]
fn post_write_corrupted_indexed_snapshots_are_never_deleted_or_counted_as_floor_and_shared_lock_is_rejected()
 {
    let root = common::unique_scratch("prune-post-write-corrupt");
    let ruleset = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&root, "default").unwrap();

    // Append 7 real snapshots so ALL 7 exist in `snapshots/index.json`:
    // days 0 (old corrupt), 1 (healthy delete), 2 (healthy fallback baseline),
    // 3 (corrupt pre-claim baseline), 4 (healthy 2nd floor!), 10 (corrupt 2nd-newest!),
    // 11 (healthy newest anchor), 12 (corrupt newest!).
    for d in [0u64, 1, 2, 3, 4, 10, 11, 12] {
        append_snap(
            &store,
            Some(T0 + d * DAY),
            6,
            Some("10.0"),
            Vec::new(),
            &ruleset,
        );
    }

    let initial = store.list().unwrap();
    assert_eq!(initial.snapshots.len(), 8);
    let site_dir = root.join("sites").join("default");

    // Write a ledger prediction recorded at `day 3 + 1h` (so uncorrupted
    // baseline would be day 3, and healthy fallback when day 3 rots is day 2!).
    let ledger_path = site_dir.join("ledger.jsonl");
    let pred_line = json!({
        "kind": "prediction",
        "id": "pred-fallback-baseline",
        "recorded_at_ms": T0 + 3 * DAY + HR,
        "claim_valid_ms": HR,
        "covers": [{"surface": "stat_device", "path": "radio_table[wifi0].channel", "entity": null}],
        "hypothesis": "test",
        "expects": null
    });
    fs::write(&ledger_path, format!("{pred_line}\n")).unwrap();

    // Simulate post-write bit-rot AFTER `index.json` was written on:
    // - index 0 (day 0: expired candidate)
    // - index 3 (day 3: pre-claim baseline `< cutoff_ms` -> must fall back to day 2!)
    // - index 5 (day 10: 2nd-newest after day 11 -> must walk back to day 4 for 2nd floor!)
    // - index 7 (day 12: newest -> must walk back to day 11 for anchor!)
    for idx in [0usize, 3, 5, 7] {
        fs::write(&initial.snapshots[idx].path, b"corrupted-after-index").unwrap();
    }

    // Verify `remove_snapshots_with_lock` rejects a shared `SiteLock`.
    {
        let shared = SiteLock::acquire_shared_if_exists(&site_dir)
            .unwrap()
            .expect(".lock created by SnapshotStore::append");
        let (removed, err) = store.remove_snapshots_with_lock(
            &shared,
            std::slice::from_ref(&initial.snapshots[1]),
            &[],
        );
        assert_eq!(removed, 0);
        assert!(err.is_some(), "shared SiteLock must be rejected");
        assert!(initial.snapshots[1].path.exists());
    }

    // Run `prune --older-than 3d --apply --json` (cutoff = day 8, so corrupt day 10
    // lies INSIDE the retention window and is caught ONLY because Step 1 verifies
    // `MIN_RETAINED_CLOCKED_SNAPSHOTS = 2` readable tail snapshots!):
    // Healthy clocked snapshots remaining before delete = days 1, 2, 4, 11 (total 4):
    // - Day 11: anchor (`kept_within_window = 1`)
    // - Day 4: 2nd floor (`protected_min_floor = 1`) because day 10 is corrupt!
    // - Day 2: fallback ledger baseline (`protected_ledger = 1`) because day 3 is corrupt!
    // - Day 1: ONLY snapshot deleted (`deleted = 1`)!
    // - Days 0, 3, 10, 12: all 4 corrupt files kept on disk (`unreadable_kept = 4`)
    //   and purged from `snapshots/index.json`!
    let (code, stdout, stderr) = run_prune(&root, &["--older-than", "3d", "--apply", "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(out["anchor_ms"], json!(T0 + 11 * DAY));
    assert_eq!(out["snapshots"]["total_clocked"], 4); // days 1, 2, 4, 11
    assert_eq!(out["snapshots"]["deleted"], 1); // only day 1
    assert!(out["snapshots"]["bytes_deleted"].as_u64().unwrap() > 0);
    assert_eq!(out["snapshots"]["kept_within_window"], 1); // day 11
    assert_eq!(out["snapshots"]["protected_min_floor"], 1); // day 4
    assert_eq!(out["snapshots"]["protected_ledger"], 1); // day 2 fallback!
    assert_eq!(out["snapshots"]["unreadable_kept"], 4); // days 0, 3, 10, 12

    for kept_idx in [0usize, 2, 3, 4, 5, 6, 7] {
        assert!(
            initial.snapshots[kept_idx].path.exists(),
            "snapshot index {kept_idx} must stay on disk"
        );
    }
    assert!(!initial.snapshots[1].path.exists(), "day 1 must be deleted");

    let snaps_dir = site_dir.join("snapshots");
    let index_val: Value =
        serde_json::from_slice(&fs::read(snaps_dir.join("index.json")).unwrap()).unwrap();
    assert_eq!(
        index_val["entries"].as_array().unwrap().len(),
        3,
        "index.json must retain only the 3 remaining healthy snapshots (days 2, 4, 11) and heal the 4 corrupt entries"
    );

    #[cfg(unix)]
    {
        fs::remove_file(&ledger_path).unwrap();
        std::os::unix::fs::symlink(root.join("missing-target"), &ledger_path).unwrap();
        let (code, _, stderr) = run_prune(&root, &["--older-than", "1h"]);
        assert_eq!(
            code,
            Some(2),
            "dangling ledger symlink must exit 2: {stderr}"
        );
    }

    fs::remove_dir_all(&root).ok();
}

#[test]
fn boundary_corruption_above_cutoff_protects_fallbacks_and_heals_index_when_nothing_deleted() {
    // 1. `--keep-transitions` when the first `>= cutoff` snapshot (day 5) is
    //    post-write corrupted on disk: day 2 (`< cutoff`, ch 11) must still be
    //    protected as the pre-transition boundary against day 10 (`>= cutoff`, ch 6).
    let root_tr = common::unique_scratch("prune-corrupt-transition-boundary");
    let ruleset = Ruleset::embedded().unwrap();
    let store_tr = SnapshotStore::open(&root_tr, "default").unwrap();
    append_snap(&store_tr, Some(T0), 11, Some("10.0"), Vec::new(), &ruleset); // day 0 (origin)
    append_snap(
        &store_tr,
        Some(T0 + DAY),
        11,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 1 (delete)
    append_snap(
        &store_tr,
        Some(T0 + 2 * DAY),
        11,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 2 (must protect!)
    append_snap(
        &store_tr,
        Some(T0 + 5 * DAY),
        11,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 5 (>= cutoff, corrupt!)
    append_snap(
        &store_tr,
        Some(T0 + 10 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 10 (ch 6)
    append_snap(
        &store_tr,
        Some(T0 + 11 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 11 (anchor; 7d cutoff = day 4)

    let tr_snaps = store_tr.list().unwrap().snapshots;
    fs::write(&tr_snaps[3].path, b"corrupt-day5-above-cutoff").unwrap();

    let (code, stdout, stderr) = run_prune(
        &root_tr,
        &[
            "--older-than",
            "7d",
            "--keep-transitions",
            "--apply",
            "--json",
        ],
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let tr_out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(tr_out["snapshots"]["deleted"], 1, "only day 1 may delete");
    assert_eq!(
        tr_out["snapshots"]["protected_transitions"], 2,
        "both day 0 (origin) and day 2 (pre-transition fallback) must be protected"
    );
    assert!(
        tr_snaps[2].path.exists(),
        "day 2 pre-transition boundary must survive"
    );
    assert!(!tr_snaps[1].path.exists(), "day 1 must delete");
    fs::remove_dir_all(&root_tr).ok();

    // 2. Ledger baseline `>= cutoff` post-write corrupted on disk, AND empty-delete
    //    `index.json` healing on a subsequent `--apply` run.
    let root_lg = common::unique_scratch("prune-corrupt-above-cutoff-ledger");
    let store_lg = SnapshotStore::open(&root_lg, "default").unwrap();
    append_snap(&store_lg, Some(T0), 6, Some("10.0"), Vec::new(), &ruleset); // day 0 (delete)
    append_snap(
        &store_lg,
        Some(T0 + 2 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 2 (< cutoff fallback baseline!)
    append_snap(
        &store_lg,
        Some(T0 + 5 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 5 (>= cutoff, corrupt!)
    append_snap(
        &store_lg,
        Some(T0 + 10 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 10
    append_snap(
        &store_lg,
        Some(T0 + 11 * DAY),
        6,
        Some("10.0"),
        Vec::new(),
        &ruleset,
    ); // day 11 (7d cutoff = day 4)

    let lg_snaps = store_lg.list().unwrap().snapshots;
    fs::write(&lg_snaps[2].path, b"corrupt-day5-ledger-baseline").unwrap();

    let site_dir = root_lg.join("sites").join("default");
    let pred_line = json!({
        "kind": "prediction",
        "id": "pred-above-cutoff-baseline",
        "recorded_at_ms": T0 + 5 * DAY + HR,
        "claim_valid_ms": HR,
        "covers": [{"surface": "stat_device", "path": "radio_table[wifi0].channel", "entity": null}],
        "hypothesis": "test",
        "expects": null
    });
    fs::write(site_dir.join("ledger.jsonl"), format!("{pred_line}\n")).unwrap();

    let (code, stdout, stderr) = run_prune(&root_lg, &["--older-than", "7d", "--apply", "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let lg_out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(lg_out["snapshots"]["deleted"], 1, "only day 0 may delete");
    assert_eq!(
        lg_out["snapshots"]["protected_ledger"], 1,
        "day 2 must be protected"
    );
    assert!(
        lg_snaps[1].path.exists(),
        "day 2 fallback baseline must survive"
    );

    // 3. Empty-`to_delete` `index.json` healing: corrupt day 10 (2nd-newest tail)
    //    when 0 snapshots are eligible to delete (`--older-than 365d --apply`),
    //    and assert `index.json` heals from 3 entries down to 2.
    let index_path = site_dir.join("snapshots").join("index.json");
    let before_entries = serde_json::from_slice::<Value>(&fs::read(&index_path).unwrap()).unwrap()
        ["entries"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(before_entries, 3); // days 2, 10, 11

    fs::write(&lg_snaps[3].path, b"corrupt-day10-no-deletes").unwrap();
    let (code, stdout, stderr) =
        run_prune(&root_lg, &["--older-than", "365d", "--apply", "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let heal_out: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(heal_out["snapshots"]["eligible_to_delete"], 0);
    assert_eq!(heal_out["snapshots"]["deleted"], 0);

    let after_entries =
        serde_json::from_slice::<Value>(&fs::read(&index_path).unwrap()).unwrap()["entries"]
            .as_array()
            .unwrap()
            .len();
    assert_eq!(
        after_entries, 2,
        "empty-delete `prune --apply` must still heal newly discovered corrupt entries out of index.json"
    );

    fs::remove_dir_all(&root_lg).ok();
}

#[test]
fn prune_event_archives_respects_month_end_cutoff_verifies_integrity_keeps_active_stream_and_rejects_shared_lock()
 {
    use uniscope::events::{
        StreamLine, list_event_archives, month_start_ms, remove_event_archives_with_lock,
    };

    let root = common::unique_scratch("prune-event-archives");
    let ruleset = Ruleset::embedded().unwrap();
    let store = SnapshotStore::open(&root, "default").unwrap();

    // Anchor snapshots at 2026-03-15 and 2026-03-16 (`--older-than 30d` -> cutoff ~2026-02-14).
    let mar_15 = month_start_ms(2026, 3).unwrap() + 14 * DAY;
    let mar_16 = month_start_ms(2026, 3).unwrap() + 15 * DAY;
    append_snap(&store, Some(mar_15), 6, Some("10.0"), Vec::new(), &ruleset);
    append_snap(&store, Some(mar_16), 6, Some("10.0"), Vec::new(), &ruleset);

    let site_dir = root.join("sites").join("default");
    let events_dir = site_dir.join("events");
    let archive_dir = events_dir.join("archive");
    fs::create_dir_all(&archive_dir).unwrap();

    let write_zst_archive = |name: &str, event_ts: u64| {
        let line = serde_json::to_string(&StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(mar_16),
            id: format!("id-{name}"),
            ts_ms: event_ts,
            record: json!({"id": format!("id-{name}"), "timestamp": event_ts, "key": "CLIENT_ROAMED_2"}),
        })
        .unwrap();
        let compressed = zstd::encode_all(format!("{line}\n").as_bytes(), 0).unwrap();
        fs::write(archive_dir.join(name), compressed).unwrap();
    };

    // 1. `2025-12.jsonl.zst`: entire month < 2026-02-14, valid -> ELIGIBLE!
    write_zst_archive("2025-12.jsonl.zst", month_start_ms(2025, 12).unwrap() + DAY);
    // 2. `2026-01.jsonl.zst`: entire month < 2026-02-14, valid -> ELIGIBLE!
    write_zst_archive("2026-01.jsonl.zst", month_start_ms(2026, 1).unwrap() + DAY);
    // A second file with valid January content but a noncanonical name is
    // foreign to the archive writer and must never become a prune candidate.
    write_zst_archive("2026-+1.jsonl.zst", month_start_ms(2026, 1).unwrap() + DAY);
    // 3. `2026-02.jsonl.zst`: month ends 2026-03-01 > cutoff (2026-02-14) -> MUST BE KEPT!
    write_zst_archive("2026-02.jsonl.zst", month_start_ms(2026, 2).unwrap() + DAY);
    // 4. `2025-10.jsonl.zst`: corrupt zstd bytes -> MUST STAY ON DISK (`unreadable_kept`)!
    fs::write(archive_dir.join("2025-10.jsonl.zst"), b"not-zstd").unwrap();
    // 5. `2025-11.jsonl.zst`: valid zstd, but holds an out-of-month timestamp (`2026-01`) ->
    //    `verify_event_archive` must catch it and keep it as `unreadable_kept`!
    write_zst_archive("2025-11.jsonl.zst", month_start_ms(2026, 1).unwrap() + DAY);
    // 5b. `2025-09.jsonl.zst`: valid zstd of 0 lines -> `verify_event_archive` must reject
    //     empty archives and keep them as `unreadable_kept`!
    let empty_zst = zstd::encode_all(&b"\n"[..], 0).unwrap();
    fs::write(archive_dir.join("2025-09.jsonl.zst"), empty_zst).unwrap();
    // 6. `.tmp-archive-2025-09` + active `events/all.jsonl` -> MUST STAY ON DISK!
    fs::write(archive_dir.join(".tmp-archive-2025-09"), b"partial").unwrap();
    fs::write(
        events_dir.join("all.jsonl"),
        b"{\"surface\":\"all\",\"synced_at_ms\":1,\"id\":\"live\",\"ts_ms\":1,\"record\":{}}\n",
    )
    .unwrap();

    // Shared `SiteLock` must be rejected by `remove_event_archives_with_lock`.
    {
        let shared = SiteLock::acquire_shared_if_exists(&site_dir)
            .unwrap()
            .unwrap();
        let listing = list_event_archives(&events_dir).unwrap();
        let (removed, err) = remove_event_archives_with_lock(
            &events_dir,
            &shared,
            std::slice::from_ref(&listing.archives[0]),
        );
        assert_eq!(removed, 0);
        assert!(err.is_some());
    }

    // Configure `[retention] events = "30d"` while keeping `snapshots = "365d"`.
    let cfg_path = root.join("ev-ret.toml");
    fs::write(&cfg_path, "[retention]\nevents = \"30d\"\n").unwrap();

    // Dry run: 2 eligible, 1 kept, 3 unreadable, 2 anomalies (temp and foreign).
    let (code, stdout, stderr) =
        run_prune(&root, &["--config", cfg_path.to_str().unwrap(), "--json"]);
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let dry: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(dry["events"]["retention"], "30d");
    assert_eq!(dry["events"]["total_archives"], 3);
    assert_eq!(dry["events"]["eligible_to_delete"], 2);
    assert_eq!(dry["events"]["deleted"], 0);
    let planned_ev_bytes = dry["events"]["bytes"].as_u64().unwrap();
    assert!(planned_ev_bytes > 0);
    assert_eq!(dry["events"]["bytes_deleted"], 0);
    assert_eq!(dry["events"]["oldest_delete_month"], "2025-12");
    assert_eq!(dry["events"]["newest_delete_month"], "2026-01");
    assert_eq!(dry["events"]["kept_archives"], 1);
    assert_eq!(dry["events"]["unreadable_kept"], 3);
    assert_eq!(dry["events"]["anomalies_kept"], 2);

    // Apply: deletes ONLY `2025-12.jsonl.zst` and `2026-01.jsonl.zst`!
    let (code, stdout, stderr) = run_prune(
        &root,
        &["--config", cfg_path.to_str().unwrap(), "--apply", "--json"],
    );
    assert_eq!(code, Some(0), "stderr: {stderr}");
    let applied: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(applied["events"]["deleted"], 2);
    assert_eq!(applied["events"]["bytes_deleted"], json!(planned_ev_bytes));

    assert!(!archive_dir.join("2025-12.jsonl.zst").exists());
    assert!(!archive_dir.join("2026-01.jsonl.zst").exists());
    assert!(archive_dir.join("2026-+1.jsonl.zst").exists());
    assert!(
        archive_dir.join("2026-02.jsonl.zst").exists(),
        "straddling month 2026-02 must survive"
    );
    assert!(
        archive_dir.join("2025-10.jsonl.zst").exists(),
        "corrupt zst archive must survive"
    );
    assert!(
        archive_dir.join("2025-11.jsonl.zst").exists(),
        "out-of-month archive must survive"
    );
    assert!(
        archive_dir.join("2025-09.jsonl.zst").exists(),
        "0-record archive must survive as unreadable evidence"
    );
    assert!(archive_dir.join(".tmp-archive-2025-09").exists());
    assert!(
        events_dir.join("all.jsonl").exists(),
        "active all.jsonl must never be deleted"
    );

    fs::remove_dir_all(&root).ok();
}
