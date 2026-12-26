//! Contract tests for the rules. The committed corpus doubles as the
//! anti-acceptance fixture: this real network has exactly ONE
//! controller-owned radio and ZERO channel displacements, so any extra
//! finding here is a rule crying wolf — worse than no rule.

use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::check::Finding;
use uniscope::check::{Confidence, Severity, SleClass, actionable, apply_context, run_rules};
use uniscope::ruleset::Ruleset;

mod common;

fn corpus() -> Map<String, Value> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut m = Map::new();
    let body: Value =
        serde_json::from_str(&fs::read_to_string(root.join("raw.json")).unwrap()).unwrap();
    m.insert("stat_device".to_string(), body);
    m
}

#[test]
fn corpus_yields_exactly_one_auto_finding_and_no_displacement() {
    // Measured truth of this deployment: device-6's na radio is the sole
    // "auto"; every pinned radio operates on its configured channel.
    let report = run_rules(
        &corpus(),
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );

    assert_eq!(
        report.schema, 2,
        "output-contract version pinned by literal"
    );
    // The channel governance rules must find exactly one thing on the real
    // corpus: the single auto radio, with zero displacement.
    let rf: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule.starts_with("governance.channel"))
        .collect();
    assert_eq!(
        rf.len(),
        1,
        "expected exactly one channel governance finding on the real corpus: {:#?}",
        report.findings
    );
    let f = rf[0];
    assert_eq!(f.rule, "governance.channel_auto");
    assert_eq!(f.severity, Severity::Info);
    assert!(f.summary.contains("never-pinned"));
    assert!(!f.evidence().is_empty(), "I13: evidence can never be empty");
    assert!(
        !f.falsifier.is_empty(),
        "T4: no finding without a falsifier"
    );
    // The RADIO surface of the corpus is fully decodable. The optimizer rules
    // legitimately refuse: this fixture was captured before `get_setting` was
    // collected and carries no `radio_ai`, and `tests/fixtures/` is EVIDENCE —
    // it is not edited to make an assertion pass. Their refusal here IS the
    // I15 behaviour under test elsewhere.
    let radio_indet: Vec<_> = report
        .indeterminate
        .iter()
        .filter(|i| i.rule.starts_with("governance.channel"))
        .collect();
    assert!(
        radio_indet.is_empty(),
        "the corpus's radio surface is fully decodable; nothing there should be \
         indeterminate: {:#?}",
        radio_indet
    );
    // ...and the optimizer rule's refusal on this fixture is PINNED, not merely
    // unchecked: the corpus was captured before `get_setting` was collected, so
    // its silence about radio_ai is the I15 behaviour and must stay visible.
    assert!(
        report
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.optimizer_state"
                && i.reason.contains("NOT the same as off")),
        "the optimizer rule stopped refusing on a fixture that carries no radio_ai: {:#?}",
        report.indeterminate
    );
}

#[test]
fn pinned_radio_operating_elsewhere_is_a_warn() {
    // SYNTHETIC (labeled): the DFS-displacement shape — pinned 100, radar
    // moved the radio to 36; UniFi does not return automatically (I20 note).
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:03", "name": "attic-ap",
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 100, "ht": 80}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36}]
        }]}),
    );
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    // Filter by rule id rather than asserting a global count: a test about ONE
    // rule that breaks whenever another rule is added is testing the registry,
    // not the rule.
    let of_rule: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "governance.channel_not_in_effect")
        .collect();
    assert_eq!(of_rule.len(), 1, "{:#?}", report.findings);
    let f = of_rule[0];
    assert_eq!(f.rule, "governance.channel_not_in_effect");
    assert_eq!(f.severity, Severity::Warn);
    assert!(f.summary.contains("100") && f.summary.contains("36"));
    // The falsifier points at attribution, not at a verdict: this rule SEES
    // displacement; it does not name the culprit.
    assert!(f.falsifier.contains("AP_CHANGED_CHANNELS"));
}

#[test]
fn auto_radio_is_never_flagged_for_displacement() {
    // Anti-acceptance: an auto radio has no pinned intent — flagging it for
    // "not being on its configured channel" would be a rule inventing intent.
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:04",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": "auto"}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let displacement: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "governance.channel_not_in_effect")
        .collect();
    assert!(displacement.is_empty(), "{displacement:#?}");
    // It IS reported as controller-owned — that is the auto rule's job.
    let auto: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "governance.channel_auto")
        .collect();
    assert_eq!(auto.len(), 1, "{:#?}", report.findings);
}

#[test]
fn missing_inputs_are_indeterminate_never_silent() {
    // I15 at every level: absent endpoint, missing stats side, missing
    // channel fields — each is a written reason, not an empty report.
    let empty = Map::new();
    let report = run_rules(
        &empty,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule == "coverage.classification"),
        "only the tool's own coverage self-report may fire here: {:#?}",
        report.findings
    );
    // EVERY registered rule must declare itself, not a fixed count of them —
    // the count version had to be edited each time a rule was added, which is
    // how "every rule declares itself" quietly degrades into "the two I
    // remembered do".
    let declared: std::collections::BTreeSet<&str> =
        report.indeterminate.iter().map(|i| i.rule).collect();
    for rule in [
        "governance.channel_auto",
        "governance.channel_not_in_effect",
        "governance.width_not_in_effect",
        "governance.min_rssi_active",
        "governance.band_2g_overlap_risk",
        "governance.optimizer_state",
        "coverage.classification",
        "capacity.ap_retry_share",
        "capacity.airtime_not_self_sustained",
    ] {
        assert!(
            declared.contains(rule),
            "{rule} stayed silent on an empty snapshot; couldn't-check is not checked-and-clean \
             (I15): {:#?}",
            report.indeterminate
        );
    }
    // NOTE: no "the set does not contain a fake rule" line here. It cannot fail
    // for any implementation and would be a 2a control in name only — it tests
    // BTreeSet::contains. The real sensitivity is that this loop DID fail when
    // the optimizer rule was added without an I15 arm.
    // Each rule's refusal names ITS OWN missing input, not one blanket reason.
    for i in &report.indeterminate {
        let names_its_input = i.reason.contains("stat/device")
            || i.reason.contains("radio_ai")
            || i.reason.contains("stat_device")
            || i.reason.contains("stat/health")
            || i.reason.contains("report/hourly.ap")
            || i.reason.contains("report/hourly.user")
            || i.reason.contains("settled signal-bearing")
            || i.reason.contains("no collection clock")
            || i.reason.contains("stat/sta")
            || i.reason.contains("rate sample")
            || i.reason.contains("rest/wlanconf");
        assert!(
            names_its_input,
            "a refusal must say what it could not read: {}",
            i.reason
        );
    }

    // Pinned radio with no stats side: displacement rule indeterminate.
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:05",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 11}]
        }]}),
    );
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule == "coverage.classification"),
        "only the tool's own coverage self-report may fire here: {:#?}",
        report.findings
    );
    let displacement_indet: Vec<_> = report
        .indeterminate
        .iter()
        .filter(|i| i.rule == "governance.channel_not_in_effect")
        .collect();
    assert_eq!(displacement_indet.len(), 1);
    assert!(
        displacement_indet[0]
            .reason
            .contains("no radio_table_stats")
    );
}

#[test]
fn unknown_pinnedness_refuses_per_rule_in_both_rules() {
    // None/Unrecognized channel settings are UNKNOWN
    // pinned-ness — the displacement rule must refuse per-rule, exactly like
    // the stats-only case, never delegate its silence to the auto rule.
    let mut no_channel = Map::new();
    no_channel.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:0d",
            "radio_table": [{"name": "wifi0", "radio": "ng"}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let report = run_rules(
        &no_channel,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let rules: Vec<&str> = report.indeterminate.iter().map(|i| i.rule).collect();
    assert!(
        rules.contains(&"governance.channel_auto")
            && rules.contains(&"governance.channel_not_in_effect"),
        "both rules must refuse on unknown pinned-ness: {rules:?}"
    );
}

#[test]
fn unrecognized_channel_spelling_is_indeterminate_not_guessed() {
    // A third spelling of channel is a refusal, not a classification.
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:06",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": "acs"}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule == "coverage.classification"),
        "{:#?}",
        report.findings
    );
    let channel_rules = report
        .indeterminate
        .iter()
        .filter(|i| i.rule.starts_with("governance.channel"))
        .count();
    assert_eq!(
        channel_rules, 2,
        "both channel rules refuse an unrecognized spelling: {:#?}",
        report.indeterminate
    );
    for i in report
        .indeterminate
        .iter()
        .filter(|i| i.rule.starts_with("governance.channel"))
    {
        assert!(i.reason.contains("acs"), "{}", i.reason);
    }
}

#[test]
fn mesh_follow_displacement_is_medium_confidence_with_uplink_evidence() {
    // SYNTHETIC (labeled), modeled on the corpus's mesh child: a PINNED mesh
    // child whose backhaul follows its wireless-uplink parent. The
    // displacement is real (the fact stands), but the benign structural
    // explanation is live: confidence caps at Medium, uplink.type rides as
    // evidence, and the falsifier names the mesh path.
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:07", "name": "mesh-child",
            "uplink": {"type": "wireless", "channel": 44},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 157}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44}]
        }]}),
    );
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_not_in_effect")
        .expect("displacement fact must still be reported");
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(f.summary.contains("wireless mesh uplink"), "{}", f.summary);
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name == "uplink.type" && e.value == "wireless"),
        "uplink.type must ride as evidence: {:#?}",
        f.evidence()
    );
    assert!(f.falsifier.contains("mesh"), "{}", f.falsifier);

    // Same displacement on a WIRED device stays High confidence.
    let mut wired = Map::new();
    wired.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:08", "name": "wired-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 100}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36}]
        }]}),
    );
    let report = run_rules(
        &wired,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert_eq!(report.findings[0].confidence, Confidence::High);
}

#[test]
fn every_i15_rung_is_a_written_reason() {
    // The three rungs the first verification found handled-but-untested:
    // stats-only radio (config side missing) — BOTH rules must refuse
    // per-rule; config present but channel key absent; pinned with stats
    // present but stats channel key absent.
    let mut stats_only = Map::new();
    stats_only.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:09",
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let report = run_rules(
        &stats_only,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule == "coverage.classification"),
        "only the tool's own coverage self-report may fire here: {:#?}",
        report.findings
    );
    let rules: Vec<&str> = report.indeterminate.iter().map(|i| i.rule).collect();
    assert!(
        rules.contains(&"governance.channel_auto")
            && rules.contains(&"governance.channel_not_in_effect"),
        "both rules must refuse per-rule, not by delegation: {rules:?}"
    );

    let mut no_channel = Map::new();
    no_channel.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:0a",
            "radio_table": [{"name": "wifi0", "radio": "ng"}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let report = run_rules(
        &no_channel,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule == "coverage.classification"),
        "only the tool's own coverage self-report may fire here: {:#?}",
        report.findings
    );
    assert!(
        report
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.channel_auto" && i.reason.contains("no channel field"))
    );
    assert!(
        report
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.channel_not_in_effect"
                && i.reason.contains("pinned-ness unknowable"))
    );

    let mut no_stats_channel = Map::new();
    no_stats_channel.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:0b",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 11}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng"}]
        }]}),
    );
    let report = run_rules(
        &no_stats_channel,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.rule == "coverage.classification"),
        "only the tool's own coverage self-report may fire here: {:#?}",
        report.findings
    );
    assert!(report.indeterminate.iter().any(|i| {
        i.rule == "governance.channel_not_in_effect" && i.reason.contains("no channel field")
    }));
}

#[test]
fn auto_radio_with_unreported_operating_channel_fabricates_nothing() {
    // Rule 3 at the evidence layer: the vendor spelled nothing, so no
    // evidence row says "unknown" — the summary states non-reporting and the
    // evidence list carries only what was read.
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:0c",
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": "auto"}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na"}]
        }]}),
    );
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_auto")
        .expect("the auto rule must speak");
    assert!(f.summary.contains("not reported"), "{}", f.summary);
    assert_eq!(
        f.evidence().len(),
        1,
        "no fabricated evidence row: {:#?}",
        f.evidence()
    );
    assert!(!format!("{:?}", f.evidence()).contains("unknown"));
}

#[test]
fn evidence_names_use_the_vendor_indexed_spelling() {
    // I18a: the vendor spells paths with the radio index — so do we, when
    // the index is known.
    let report = run_rules(
        &corpus(),
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let f = &report.findings[0];
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name == "radio_table[wifi1].channel"),
        "{:#?}",
        f.evidence()
    );
}

#[test]
fn mesh_child_uplink_radio_on_auto_is_expected_not_debt() {
    // On the REAL corpus: the mesh child's na radio ("auto", operating
    // 44 == uplink.channel 44) must be reported as EXPECTED mesh-follow, with
    // a falsifier that does NOT advise pinning — that advice would break the
    // backhaul.
    let report = run_rules(
        &corpus(),
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_auto")
        .expect("the auto rule must speak about the mesh child");
    assert!(f.summary.contains("expected"), "{}", f.summary);
    assert!(f.summary.contains("mesh uplink"), "{}", f.summary);
    assert!(
        !f.falsifier.contains("operator pins it"),
        "pin-it advice on a mesh child degrades the network: {}",
        f.falsifier
    );
    assert!(f.falsifier.contains("uplink"), "{}", f.falsifier);
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name == "uplink.channel" && e.value == "44"),
        "{:#?}",
        f.evidence()
    );

    // And a NON-mesh auto radio keeps the generic framing + pin falsifier —
    // expectedness is claimed only when the channels are equal.
    let mut wired_auto = Map::new();
    wired_auto.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:30", "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": "auto"}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let report = run_rules(
        &wired_auto,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let f = &report.findings[0];
    assert!(!f.summary.contains("expected"), "{}", f.summary);
    assert!(f.falsifier.contains("operator pins it"), "{}", f.falsifier);

    // Wireless uplink but operating channel DIVERGES from uplink.channel:
    // no channel equality, no expectedness claim.
    let mut diverged = Map::new();
    diverged.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:00:31", "uplink": {"type": "wireless", "channel": 44},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": "auto"}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 157}]
        }]}),
    );
    let report = run_rules(
        &diverged,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    assert!(!report.findings[0].summary.contains("expected"));
}

// ---------------------------------------------------------------------------
// The optimizer rules. Payloads SYNTHETIC but shaped from a real `radio_ai`
// object (Measured 2026-08-30).
// ---------------------------------------------------------------------------

fn with_optimizer(enabled: bool, auto: bool, extra: Value) -> Map<String, Value> {
    let mut m = Map::new();
    let mut ai = json!({
        "key": "radio_ai",
        "enabled": enabled,
        "auto_enabled": auto,
        "cron_expr": "0 3 * * *",
        "optimize": ["channel"],
        "radios": ["ng", "na", "6e"],
        "radios_configuration": [
            {"radio": "na", "channel_width": 80, "dfs": true},
            {"radio": "ng", "channel_width": 20, "dfs": false}
        ]
    });
    if let (Some(a), Some(e)) = (ai.as_object_mut(), extra.as_object()) {
        for (k, v) in e {
            a.insert(k.clone(), v.clone());
        }
    }
    m.insert("get_setting".to_string(), json!({"data": [ai]}));
    m
}

fn pinned_5ghz(channel: u64, width: u64) -> Value {
    json!({"data": [{
        "mac": "02:00:00:00:00:09", "name": "ap",
        "radio_table": [{"name": "wifi1", "radio": "na", "channel": channel, "ht": width}],
        "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": channel}]
    }]})
}

/// The optimizer's state is reported whether or not it is armed, and the rule
/// does NOT claim which of the two booleans gates execution.
///
/// The one observed combination is `enabled: true` + `auto_enabled: false` +
/// no channel movement. That is consistent with `auto_enabled` gating and
/// does not isolate it — the other cells of the 2x2 have not been observed.
#[test]
fn optimizer_state_is_reported_without_claiming_which_boolean_gates_it() {
    let rs = Ruleset::embedded().unwrap();
    for (enabled, auto, want) in [
        (false, false, Severity::Info),
        (true, false, Severity::Warn),
        (false, true, Severity::Warn),
        (true, true, Severity::Warn),
    ] {
        let report = run_rules(
            &with_optimizer(enabled, auto, json!({})),
            &rs,
            Some(1_000 * 3_600_000),
        );
        let f = report
            .findings
            .iter()
            .find(|f| f.rule == "governance.optimizer_state")
            .expect("the optimizer's state must always be stated");
        assert_eq!(
            f.severity, want,
            "enabled={enabled} auto_enabled={auto}: {}",
            f.summary
        );
        // Both values are always on the record, and both spellings appear.
        assert!(
            f.summary.contains(&format!("enabled={enabled}")),
            "{}",
            f.summary
        );
        assert!(
            f.summary.contains(&format!("auto_enabled={auto}")),
            "{}",
            f.summary
        );
        // The hedge belongs in EVERY cell of the 2x2, not just the armed ones.
        // Saying "not armed" when both read false would adjudicate a cell
        // nobody has observed, and the common output path (both false) must
        // carry the hedge too.
        assert!(
            f.summary.contains("UNDETERMINED"),
            "enabled={enabled} auto_enabled={auto} shipped without the hedge: {}",
            f.summary
        );
        assert!(
            !f.summary.contains("not armed"),
            "'not armed' asserts the conjunction gates execution: {}",
            f.summary
        );
        // And it must not predict consequences it has one observation of.
        assert!(
            !f.summary.contains("at risk"),
            "the repo's only measurement of this object refutes a risk claim on \
             enabled=true/auto_enabled=false: {}",
            f.summary
        );
    }
}

/// `unset` is a third value and must not print as `false`. For a gate on a
/// channel optimizer the difference is the whole finding (rule 3).
#[test]
fn an_absent_gate_is_unset_not_false() {
    let rs = Ruleset::embedded().unwrap();
    let mut responses = with_optimizer(true, false, json!({}));
    // Remove auto_enabled entirely.
    if let Some(row) = responses
        .get_mut("get_setting")
        .and_then(|g| g.get_mut("data"))
        .and_then(|d| d.get_mut(0))
        .and_then(Value::as_object_mut)
    {
        row.remove("auto_enabled");
    }
    let report = run_rules(&responses, &rs, Some(1_000 * 3_600_000));
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "governance.optimizer_state")
        .unwrap();
    // The VALUE line must say unset. The summary also cites the measured cell,
    // which legitimately contains the literal `auto_enabled=false` — so this
    // targets the reported value and the evidence, not the whole string.
    assert!(
        f.summary.contains("with enabled=true, auto_enabled=unset"),
        "absence printed as a value: {}",
        f.summary
    );
    let ev = f.evidence();
    let auto = ev
        .iter()
        .find(|e| e.name == "radio_ai.auto_enabled")
        .expect("the gate must be in evidence even when absent");
    assert_eq!(auto.value, "unset", "absence printed as false in evidence");
}

/// An absent `radio_ai` is NOT "the optimizer is off". The I21 projection may
/// have dropped it, the endpoint may have failed, or this controller may not
/// ship it — all three are "we cannot say", and reading absence as safety is
/// the exact inversion this project exists to refuse.
#[test]
fn an_absent_optimizer_object_is_indeterminate_never_off() {
    let rs = Ruleset::embedded().unwrap();
    let mut responses = Map::new();
    responses.insert("stat_device".to_string(), pinned_5ghz(149, 40));
    let report = run_rules(&responses, &rs, Some(1_000 * 3_600_000));
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule.starts_with("governance.optimizer")),
        "an absent radio_ai produced a finding about the optimizer: {:#?}",
        report.findings
    );
    let i = report
        .indeterminate
        .iter()
        .find(|i| i.rule == "governance.optimizer_state")
        .expect("the optimizer rule stayed silent");
    assert!(
        i.reason.contains("NOT the same as off"),
        "the refusal must refuse the inversion: {}",
        i.reason
    );
}

// ---------------------------------------------------------------------------
// coverage.classification (I25): the tool reporting its own epistemic state.
// ---------------------------------------------------------------------------

/// The gap between "what we classify" and "what we observe" is a NUMBER the
/// operator sees, not an assumption buried in TOML. I25.
#[test]
fn classification_coverage_reports_the_unclassified_share() {
    let rs = Ruleset::embedded().unwrap();
    let report = run_rules(&corpus(), &rs, Some(1_000 * 3_600_000));
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "coverage.classification")
        .expect("the tool must state how much of the device object it has an opinion about");

    // It is META, not an SLE class: a self-report must not inflate the coverage
    // measured against the external industry checklist.
    assert_eq!(f.sle, uniscope::check::SleClass::Meta);
    // It is INFO and must NEVER drive the exit code — an operator paged nightly
    // because a vendor object is large learns to ignore the numbers that matter.
    assert_eq!(f.severity, Severity::Info);
    let mut only_this = uniscope::check::CheckReport {
        schema: uniscope::check::CHECK_SCHEMA,
        snapshot: None,
        corpus: None,
        findings: vec![],
        indeterminate: vec![],
        rules_evaluated: Default::default(),
    };
    only_this.findings.push(f.clone());
    assert_eq!(
        uniscope::check::actionable(&only_this),
        0,
        "the tool's self-report reached the exit code"
    );

    // The counts must add up to the observed total — a split that does not
    // partition is a number that means nothing.
    let n = |name: &str| -> u64 {
        f.evidence()
            .iter()
            .find(|e| e.name == name)
            .unwrap_or_else(|| panic!("missing evidence {name}"))
            .value
            .parse()
            .unwrap()
    };
    let (observed, tel, unc) = (
        n("stat_device top-level fields observed"),
        n("classified telemetry"),
        n("unclassified (treated as config)"),
    );
    assert!(observed > 0);
    assert_eq!(tel + unc, observed, "the split does not partition");
    assert!(!f.falsifier.is_empty());
}

/// Empty is not clean and silence is not absence (rule 3a). Zero rows and a
/// missing surface are different facts, and NEITHER supports a coverage claim.
#[test]
fn classification_coverage_refuses_rather_than_reporting_zero() {
    let rs = Ruleset::embedded().unwrap();
    for (label, responses) in [
        ("surface absent", Map::new()),
        ("zero rows", {
            let mut m = Map::new();
            m.insert("stat_device".to_string(), json!({"data": []}));
            m
        }),
        ("rows with no fields", {
            let mut m = Map::new();
            m.insert("stat_device".to_string(), json!({"data": [{}]}));
            m
        }),
    ] {
        let report = run_rules(&responses, &rs, Some(1_000 * 3_600_000));
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == "coverage.classification"),
            "[{label}] reported coverage over nothing"
        );
        assert!(
            report
                .indeterminate
                .iter()
                .any(|i| i.rule == "coverage.classification"),
            "[{label}] stayed silent instead of refusing"
        );
    }
}

// ---------------------------------------------------------------------------
// capacity.ap_retry_share — the first rule in a BORROWED SLE class, and the
// first gated by a configurable threshold (I26).
// ---------------------------------------------------------------------------

const NOW: u64 = 100 * 3_600_000;
const HR: u64 = 3_600_000;

/// Hourly buckets for one AP. `shares` are percentages, oldest first, all
/// SETTLED relative to NOW unless `include_open` adds a bucket at NOW's hour.
fn hourly(ap: &str, shares: &[f64], include_open: bool) -> Map<String, Value> {
    let mut rows: Vec<Value> = shares
        .iter()
        .enumerate()
        .map(|(i, pct)| {
            let at = NOW - ((shares.len() - i) as u64) * HR;
            json!({"ap": ap, "time": at, "wifi_tx_attempts": 1000.0,
                   "tx_retries": 10.0 * pct})
        })
        .collect();
    if include_open {
        // The hour NOW falls inside: a partial accumulation, deliberately with a
        // wild share so its inclusion would be visible.
        rows.push(json!({"ap": ap, "time": NOW, "wifi_tx_attempts": 100.0,
                         "tx_retries": 99.0}));
    }
    let mut m = Map::new();
    m.insert("report_hourly_ap".to_string(), json!({"data": rows}));
    m
}

fn retry_finding(responses: &Map<String, Value>, rs: &Ruleset) -> Option<Finding> {
    run_rules(responses, rs, Some(NOW))
        .findings
        .into_iter()
        .find(|f| f.rule == "capacity.ap_retry_share")
}

/// A rule runs on whatever network it is pointed at. Its text may say what the
/// log shows; it may not say what once happened somewhere else.
#[test]
fn a_finding_says_nothing_about_a_deployment_it_was_not_run_on() {
    let rs = Ruleset::embedded().unwrap();
    let f =
        retry_finding(&hourly("ap1", &[18.0; 24], false), &rs).expect("a sustained share fires");
    let text = format!("{} {}", f.summary, f.falsifier).to_lowercase();
    for phrase in [
        "this deployment",
        "already happened",
        "has happened",
        "we saw",
        "we measured",
    ] {
        assert!(
            !text.contains(phrase),
            "the finding recounts history it cannot know ({phrase:?}): {text}"
        );
    }
    // Control: the caution the sentence carried is still there.
    assert!(
        f.falsifier.contains("weak evidence of \"sustained\""),
        "{}",
        f.falsifier
    );
}

/// The claim is SUSTAINED, so it rests on the median — one bad hour is weather.
/// A rule that fired on any single spike would report weather as capacity.
#[test]
fn a_single_bad_hour_does_not_make_a_sustained_share() {
    let rs = Ruleset::embedded().unwrap();
    // 23 quiet hours and one catastrophe: median stays ~2%.
    let mut shares = vec![2.0; 23];
    shares.push(95.0);
    assert!(
        retry_finding(&hourly("ap1", &shares, false), &rs).is_none(),
        "a single spike was reported as a sustained share"
    );
    // Control: the same harness DOES fire when the elevation is sustained, so
    // the silence above is a decision and not a dead branch.
    let f = retry_finding(&hourly("ap1", &[18.0; 24], false), &rs)
        .expect("a sustained 18% must be reported at the shipped 10% threshold");
    assert!(f.summary.contains("median 18.0%"), "{}", f.summary);
}

/// The open bucket is a partial accumulation whose magnitude is not comparable
/// to its neighbours, so it must be excluded — and COUNTED,
/// because silently dropping data is how a sample size becomes a lie.
#[test]
fn the_unsettled_bucket_is_excluded_and_counted() {
    let rs = Ruleset::embedded().unwrap();
    // 24 settled hours at 2%, plus an open hour at 99%. If the open bucket
    // leaked in, the median would move and the finding would fire.
    let responses = hourly("ap1", &[2.0; 24], true);
    assert!(
        retry_finding(&responses, &rs).is_none(),
        "a partial hour leaked into a sustained-share claim"
    );
    // And when the rule DOES fire, it says how many it set aside.
    let f = retry_finding(&hourly("ap1", &[18.0; 24], true), &rs).unwrap();
    let ev = f.evidence();
    let excluded = ev
        .iter()
        .find(|e| e.name == "buckets excluded as unsettled")
        .expect("the exclusion must be stated");
    assert_eq!(excluded.value, "1");
    assert!(
        ev.iter()
            .any(|e| e.name == "settled buckets" && e.value == "24")
    );
}

/// Without the snapshot's own clock there is no way to tell a settled hour from
/// a partial one, and averaging a 7-minute sample in with 24 full hours is the
/// exact metrology error this rule exists to avoid. Refuse, don't guess.
#[test]
fn no_clock_means_no_sustained_share() {
    let rs = Ruleset::embedded().unwrap();
    let report = run_rules(&hourly("ap1", &[18.0; 24], true), &rs, None);
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == "capacity.ap_retry_share"),
        "a sustained share was computed without a clock"
    );
    let i = report
        .indeterminate
        .iter()
        .find(|i| i.rule == "capacity.ap_retry_share")
        .expect("the rule must declare itself unable to run");
    assert!(i.reason.contains("collected_at_ms"), "{}", i.reason);
}

/// Too few settled hours is a REFUSAL, not a clean bill of health. A "sustained"
/// share from one hour would be a category error wearing a median.
#[test]
fn too_few_settled_buckets_is_indeterminate_not_quiet() {
    let rs = Ruleset::embedded().unwrap();
    let report = run_rules(&hourly("ap1", &[50.0, 50.0], false), &rs, Some(NOW));
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == "capacity.ap_retry_share"),
        "two hours produced a sustained claim"
    );
    assert!(
        report
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.ap_retry_share" && i.reason.contains("too few")),
        "{:#?}",
        report.indeterminate
    );
    // Control: three IS enough, so the refusal above is about the sample size.
    assert!(retry_finding(&hourly("ap1", &[50.0; 3], false), &rs).is_some());
}

/// An hour with no transmit attempts has no retry share. Counting it as 0%
/// would drag a median down with an hour nothing was measured in (rule 3).
#[test]
fn an_idle_hour_is_skipped_not_counted_as_zero() {
    let rs = Ruleset::embedded().unwrap();
    // Three busy hours at 30% plus twenty idle hours. If idle counted as 0%,
    // the median would be 0 and nothing would fire.
    let mut rows: Vec<Value> = (0..20)
        .map(|i| {
            json!({"ap": "ap1", "time": NOW - (30 - i) * HR,
                        "wifi_tx_attempts": 0.0, "tx_retries": 0.0})
        })
        .collect();
    for i in 0..3 {
        rows.push(json!({"ap": "ap1", "time": NOW - (5 - i) * HR,
                         "wifi_tx_attempts": 1000.0, "tx_retries": 300.0}));
    }
    let mut responses = Map::new();
    responses.insert("report_hourly_ap".to_string(), json!({"data": rows}));
    let f = retry_finding(&responses, &rs).expect("idle hours were counted as 0%");
    assert!(f.summary.contains("median 30.0%"), "{}", f.summary);
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name == "settled buckets" && e.value == "3"),
        "the sample must be the hours actually measured"
    );
}

/// I26: a configurable gate makes the claim conditional, so the finding NAMES
/// the value that gated it — and raising the threshold silences it, which is the
/// asymmetry the config file warns about.
#[test]
fn the_finding_names_the_threshold_in_force_and_the_operator_can_move_it() {
    let responses = hourly("ap1", &[15.0; 24], false);

    let shipped = Ruleset::embedded().unwrap();
    let f = retry_finding(&responses, &shipped).expect("15% must fire at the shipped 10%");
    assert!(
        f.summary.contains("10.0% threshold in force"),
        "{}",
        f.summary
    );
    assert!(
        f.evidence().iter().any(|e| e.name
            == "threshold in force (thresholds.ap_retry_pct)"
            && e.value == "10.0%"),
        "the gating value must be evidence, not just prose"
    );
    assert!(f.falsifier.contains("10.0%"), "{}", f.falsifier);

    // Raise it: the same data goes silent. This is the silencing direction, and
    // it is a documented operator choice rather than a bug.
    let dir = common::unique_scratch("thresh");
    let path = dir.join("c.toml");
    fs::write(&path, "[thresholds]\nap_retry_pct = 20.0\n").unwrap();
    let raised = Ruleset::load(Some(&path)).unwrap();
    assert!(retry_finding(&responses, &raised).is_none());

    // Lower it: fires with the new value named.
    let path2 = dir.join("low.toml");
    fs::write(&path2, "[thresholds]\nap_retry_pct = 5.0\n").unwrap();
    let lowered = Ruleset::load(Some(&path2)).unwrap();
    let f2 = retry_finding(&responses, &lowered).unwrap();
    assert!(
        f2.summary.contains("5.0% threshold in force"),
        "{}",
        f2.summary
    );
    fs::remove_dir_all(&dir).ok();
}

/// An overlay that writes a `[thresholds]` section without naming this key must
/// not silently reset it — the `opaque_min_len` defect, generalised by I26.
#[test]
fn a_thresholds_section_that_omits_a_key_does_not_reset_it() {
    let dir = common::unique_scratch("threshomit");
    let path = dir.join("c.toml");
    // A section present but this key absent. (Written with a comment only, so
    // the table exists and the field does not.)
    fs::write(&path, "[thresholds]\n# nothing set here\n").unwrap();
    let rs = Ruleset::load(Some(&path)).unwrap();
    let shipped = Ruleset::embedded().unwrap().thresholds.ap_retry_pct();
    assert_eq!(
        rs.thresholds.ap_retry_pct(),
        shipped,
        "an omitted key reset the shipped threshold"
    );
    // The assertion above is only meaningful because the shipped value DIFFERS
    // from the code fallback. If config shipped 10.0 and the constant were
    // 10.0, replacing the guarded merge with a blind assignment would leave
    // the suite green. Pin the premise.
    assert_eq!(
        shipped, 10.0,
        "the shipped threshold moved; re-check this test"
    );
    let bare = Ruleset::load(Some(&dir.join("nonexistent.toml"))).unwrap();
    assert_eq!(bare.thresholds.ap_retry_pct(), 10.0);
    fs::remove_dir_all(&dir).ok();
}

/// A threshold is part of the ruleset fingerprint, because a finding's verdict
/// depends on it and an artifact must record which values were in force.
#[test]
fn moving_a_threshold_moves_the_ruleset_fingerprint() {
    let dir = common::unique_scratch("threshfp");
    let path = dir.join("c.toml");
    fs::write(&path, "[thresholds]\nap_retry_pct = 20.0\n").unwrap();
    let moved = Ruleset::load(Some(&path)).unwrap();
    let shipped = Ruleset::embedded().unwrap();
    assert_ne!(
        moved.fingerprint(),
        shipped.fingerprint(),
        "a threshold change left no trace in the artifact"
    );
    assert!(
        moved
            .basis_lines()
            .iter()
            .any(|l| l.contains("thresholds in force") && l.contains("20")),
        "the snapshot's own basis must name the threshold: {:?}",
        moved.basis_lines()
    );
    fs::remove_dir_all(&dir).ok();
}

/// The finding must name what it CANNOT distinguish. A retry share consistent
/// with five different mechanisms, reported as one of them, is the verdict this
/// project was built in response to.
#[test]
fn the_finding_refuses_to_name_a_cause() {
    let rs = Ruleset::embedded().unwrap();
    let f = retry_finding(&hourly("ap1", &[25.0; 24], false), &rs).unwrap();
    for mechanism in [
        "range or SNR",
        "co-channel contention",
        "non-Wi-Fi energy",
        "legacy-rate clients",
        "hidden nodes",
    ] {
        assert!(
            f.summary.contains(mechanism),
            "the finding dropped an undistinguished explanation: {mechanism}"
        );
    }
    assert!(
        f.summary.contains("CANNOT TELL THEM APART"),
        "{}",
        f.summary
    );
    // Vantage, per rule 5: it must say whose measurement this is.
    assert!(f.summary.contains("AP-vantage"), "{}", f.summary);
    assert!(f.summary.contains("transmit-side"), "{}", f.summary);
    // And it occupies a BORROWED SLE class, not one of ours.
    assert_eq!(f.sle, uniscope::check::SleClass::Capacity);
}

/// The median must BE the median. `shares[len/2]` is the upper middle value for
/// even n, and live n is 24, so the wrong statistic under a label that says
/// "median" can flip a verdict.
#[test]
fn the_reported_median_is_the_median_not_the_upper_middle_value() {
    let rs = Ruleset::embedded().unwrap();
    // 12 hours at 0% and 12 at 11%: true median 5.5% (silent), upper middle
    // 11.0% (fires at the shipped 10%).
    let mut shares = vec![0.0; 12];
    shares.extend(vec![11.0; 12]);
    assert!(
        retry_finding(&hourly("ap1", &shares, false), &rs).is_none(),
        "the upper middle value fired where the median would not"
    );
    // Even-n median is the mean of the two middle values.
    let f = retry_finding(&hourly("ap1", &[10.0, 10.0, 20.0, 20.0], false), &rs)
        .expect("median 15% must fire");
    assert!(f.summary.contains("median 15.0%"), "{}", f.summary);
    // Odd n keeps the middle element.
    let f = retry_finding(&hourly("ap1", &[1.0, 30.0, 40.0], false), &rs).unwrap();
    assert!(f.summary.contains("median 30.0%"), "{}", f.summary);
}

/// A MEAN would let one catastrophic hour carry the day, which is the same
/// failure `a_single_bad_hour_does_not_make_a_sustained_share` guards — but that
/// fixture cannot tell median from mean, so this one pins the statistic itself.
#[test]
fn the_statistic_is_a_median_and_not_a_mean() {
    let rs = Ruleset::embedded().unwrap();
    // Mean 24.5%, median 2.0%: a mean-based rule fires, a median-based one
    // stays quiet. (23 hours at 2%, one at 540% is impossible; use 23 at 2%
    // plus one at 99% -> mean 6%, still under. So make the split even.)
    let mut shares = vec![2.0; 12];
    shares.extend(vec![99.0; 11]);
    // 12 low + 11 high, n=23 odd, median = the 12th = 2.0; mean = ~48%.
    let f = retry_finding(&hourly("ap1", &shares, false), &rs);
    assert!(
        f.is_none(),
        "a mean-shaped statistic reported a day whose median hour was 2%: {:?}",
        f.map(|f| f.summary)
    );
}

/// The severity IS the contract: `check` exits 1 because this rule warns. A rule
/// that quietly became Info would remove that exit-code behaviour.
#[test]
fn exceeding_the_threshold_warns_and_drives_the_exit_code() {
    let rs = Ruleset::embedded().unwrap();
    let responses = hourly("ap1", &[25.0; 24], false);
    let f = retry_finding(&responses, &rs).unwrap();
    assert_eq!(f.severity, Severity::Warn, "{}", f.summary);
    let report = run_rules(&responses, &rs, Some(NOW));
    assert!(
        uniscope::check::actionable(&report) > 0,
        "a sustained retry share did not reach the exit code"
    );
}

/// The committed capture of this endpoint carries `tx_retries` on all 676 rows
/// and `wifi_tx_attempts` on ZERO. A rule that stays silent over it — zero
/// findings AND zero indeterminate — is reporting "checked and clean" for a
/// surface it could not read (I15).
#[test]
fn the_committed_capture_lacks_the_denominator_and_the_rule_refuses_rather_than_going_quiet() {
    let raw = fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests")
            .join("fixtures")
            .join("rpt.json"),
    )
    .expect("the committed capture must exist");
    let body: Value = serde_json::from_str(&raw).unwrap();
    let rows = body.get("data").and_then(Value::as_array).unwrap().clone();
    assert!(
        rows.iter().all(|r| r.get("wifi_tx_attempts").is_none()),
        "the fixture gained a denominator; this test's premise is gone"
    );
    let mut responses = Map::new();
    responses.insert("report_hourly_ap".to_string(), json!({"data": rows}));

    // A clock far past every bucket, so nothing is excluded as unsettled and the
    // ONLY reason for silence would be the missing denominator.
    let report = run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(u64::MAX / 2),
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule == "capacity.ap_retry_share"),
        "a share was computed without a denominator"
    );
    let refusals: Vec<&str> = report
        .indeterminate
        .iter()
        .filter(|i| i.rule == "capacity.ap_retry_share")
        .map(|i| i.reason.as_str())
        .collect();
    assert!(
        !refusals.is_empty(),
        "the rule went silent over the project's own capture of the surface it parses"
    );
    assert!(
        refusals.iter().any(|r| r.contains("wifi_tx_attempts")),
        "the refusal must name the missing term: {refusals:?}"
    );
}

/// Zero rows is a recorded fact, not a quiet day (rule 3a).
#[test]
fn an_empty_hourly_surface_refuses_rather_than_passing() {
    let mut responses = Map::new();
    responses.insert("report_hourly_ap".to_string(), json!({"data": []}));
    let report = run_rules(&responses, &Ruleset::embedded().unwrap(), Some(NOW));
    assert!(
        report
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.ap_retry_share" && i.reason.contains("no rows")),
        "{:#?}",
        report.indeterminate
    );
}

/// A collector older than the binary reading its log: endpoints can be
/// registered, tested and documented and still never be collected, while
/// every command reports success.
///
/// The signal is the ENDPOINT SET, not the schema and not the version string.
/// An endpoint can be added with no schema bump and no version change, so
/// either of those signals would be SILENT through exactly the failure they
/// would be added to catch.
#[test]
fn a_snapshot_missing_planned_surfaces_says_so() {
    let planned: Vec<String> = uniscope::collect::snapshot_plan(Some(0))
        .into_iter()
        .map(|(e, _)| e.name().to_string())
        .collect();
    let record = |name: &str| uniscope::log::FetchRecord {
        endpoint: name.to_string(),
        method: "GET".to_string(),
        path: format!("api/s/default/{name}"),
        outcome: uniscope::log::FetchOutcome::Ok {
            envelope: "v1_meta_data".to_string(),
            rows: Some(1),
        },
        latency_ms: Some(1),
        fetched_at_ms: Some(0),
    };

    // A complete snapshot is SILENT. Without this leg the rule could fire on
    // everything and still look correct (rule 2a — a probe that cannot fail).
    let bare = || uniscope::log::Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".to_string(),
        controller: uniscope::log::ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: None,
        },
        collected_at_ms: Some(NOW),
        duration_ms: 1,
        drift_hash: "0".to_string(),
        drift_basis: uniscope::log::drift_basis(&Ruleset::embedded().unwrap()),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses: Map::new(),
    };
    let mut full = bare();
    full.fetches = planned.iter().map(|n| record(n)).collect();
    assert!(
        uniscope::check::collector_coverage(&full).is_none(),
        "a fully-covered snapshot was reported as stale"
    );

    // Drop exactly the two surfaces the real incident dropped.
    let mut stale = bare();
    stale.fetches = planned
        .iter()
        .filter(|n| *n != "report_hourly_user" && *n != "stat_sysinfo")
        .map(|n| record(n))
        .collect();
    // ...and add a record OUTSIDE the plan, as real snapshots carry (site
    // resolution), so the arithmetic is exercised with one.
    stale.fetches.push(record("self_sites"));

    let f = uniscope::check::collector_coverage(&stale).expect("two absent surfaces, silent");
    assert_eq!(f.severity, Severity::Warn);
    assert!(f.summary.contains("report_hourly_user"), "{}", f.summary);
    assert!(f.summary.contains("stat_sysinfo"), "{}", f.summary);
    // The count must be inside ONE universe: "8 of 10", never "9 vs 10 with 2
    // missing", which does not add up and reads as a miscount.
    let n = planned.len();
    assert!(
        f.summary
            .contains(&format!("{} of the {n} surfaces", n - 2)),
        "{}",
        f.summary
    );
    // The rule must say why the endpoint set is the signal and the build stamp
    // is not, or a reader concludes the stamp is the check. It is not: two
    // revisions differ on every commit, so it identifies the binary without
    // saying whether the difference matters.
    assert!(
        f.evidence().iter().any(|e| e
            .value
            .contains("identifies the build but not the consequence")),
        "{:#?}",
        f.evidence()
    );
    // Falsifiable by an action the operator can actually take.
    assert!(
        f.falsifier.contains("collect --snapshot"),
        "{}",
        f.falsifier
    );
}

// ---------------------------------------------------------------------------
// coverage.client_signal_sustained
// ---------------------------------------------------------------------------

const CLI: &str = "02:00:00:00:ba:8d";

/// A ruleset from literal TOML in a scratch dir.
fn ruleset_from_text(body: &str) -> (Ruleset, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "ud-cov-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.toml");
    fs::write(&path, body).unwrap();
    (Ruleset::load(Some(&path)).expect("overlay must load"), dir)
}

fn ruleset_with_threshold(line: &str) -> (Ruleset, PathBuf) {
    ruleset_from_text(&format!("[thresholds]\n{line}\n"))
}

static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Hourly signal buckets for one client, oldest first, all SETTLED vs NOW.
/// `None` means the bucket exists but carries no `signal` — a real shape on this
/// surface, and not the same as the bucket being absent.
fn usig(mac: &str, dbm: &[Option<f64>]) -> Map<String, Value> {
    let rows: Vec<Value> = dbm
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let at = NOW - ((dbm.len() - i) as u64) * HR;
            let mut o = json!({"user": mac, "time": at, "satisfaction": 95.0});
            if let Some(s) = v {
                o["signal"] = json!(s);
            }
            o
        })
        .collect();
    let mut m = Map::new();
    m.insert("report_hourly_user".to_string(), json!({ "data": rows }));
    m.insert(
        "stat_sta".to_string(),
        json!({"data": [{"mac": mac, "name": "attic-sensor"}]}),
    );
    m
}

/// Hourly buckets for one AP whose newest bucket ends `back` hours before NOW.
fn hourly_at(ap: &str, shares: &[f64], back: u64) -> Map<String, Value> {
    let rows: Vec<Value> = shares
        .iter()
        .enumerate()
        .map(|(i, pct)| {
            let at = NOW - (back - i as u64) * HR;
            json!({"ap": ap, "time": at, "wifi_tx_attempts": 1000.0,
                   "tx_retries": 1000.0 * pct / 100.0})
        })
        .collect();
    let mut m = Map::new();
    m.insert("report_hourly_ap".to_string(), json!({ "data": rows }));
    m
}

fn signal_finding(r: &Map<String, Value>, rs: &Ruleset) -> Option<Finding> {
    run_rules(r, rs, Some(NOW))
        .findings
        .into_iter()
        .find(|f| f.rule == "coverage.client_signal_sustained")
}

#[test]
fn a_client_sustained_below_the_threshold_is_reported() {
    let rs = Ruleset::embedded().unwrap();
    let f = signal_finding(&usig(CLI, &[Some(-78.0); 6]), &rs).expect("sustained -78 must fire");
    assert_eq!(f.severity, Severity::Warn);
    assert_eq!(f.sle, SleClass::Coverage);
    assert!(f.summary.contains("median -78.0 dBm"), "{}", f.summary);
    assert!(
        f.summary.contains("-72.0 dBm threshold in force"),
        "{}",
        f.summary
    );
    // The uplink/downlink asymmetry is the finding's whole epistemic content and
    // must not be optional prose.
    assert!(
        f.summary.contains("AP HEARS FROM the client")
            && f.summary.contains("decides whether it roams"),
        "{}",
        f.summary
    );
    // Four undistinguished mechanisms, and a refusal to choose.
    assert!(
        f.summary.contains("CANNOT TELL THEM APART"),
        "{}",
        f.summary
    );
    assert!(
        f.falsifier.contains("series --metric client.signal_dbm"),
        "{}",
        f.falsifier
    );
    // The finding must name the vantage limit: no `ap` field on this surface.
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.value.contains("no\n `ap` field") || e.value.contains("no `ap` field")),
        "{:#?}",
        f.evidence()
    );
}

/// ANTI-ACCEPTANCE. The measured case that motivates the whole rule: a phone at
/// -86.66 dBm for one hour of 23, spanning -68.92 to -50.69 in the rest
/// (snapshot 2026-08-31T06-39-19Z). A point read during that hour condemns
/// coverage that is fine, and a mean would too. The median must not.
#[test]
fn one_terrible_hour_is_not_sustained_low_coverage() {
    let rs = Ruleset::embedded().unwrap();
    let mut hours = vec![Some(-64.0); 22];
    hours.push(Some(-86.66));
    assert!(
        signal_finding(&usig(CLI, &hours), &rs).is_none(),
        "a single excursion was reported as sustained coverage"
    );
    // ...and the excursion is still visible in the series, which is where it
    // belongs. The rule's silence is not the log forgetting.
    assert!(hours.iter().any(|h| *h == Some(-86.66)));

    // THE FIXTURE ABOVE CANNOT TELL MEDIAN FROM MEAN: 22 hours at -64 plus one
    // at -86.66 averages to -64.99, silent either way. Pin the statistic where
    // the two actually disagree: 12 hours at -70 and 5 at -95 has a median of
    // -70 (silent) and a mean of -77.4 (fires).
    let mut bimodal = vec![Some(-95.0); 5];
    bimodal.extend(vec![Some(-70.0); 12]);
    assert!(
        signal_finding(&usig(CLI, &bimodal), &rs).is_none(),
        "a mean-shaped statistic reported a client whose median hour was -70 dBm"
    );
}

/// THE THRESHOLD DIRECTION IS INVERTED FOR THIS RULE and that is a documented
/// hazard: for every other knob, raising the number suppresses findings. dBm is
/// negative, so raising `client_signal_dbm` reports MORE clients. A reader who
/// transfers the usual intuition silences nothing and amplifies instead.
#[test]
fn raising_the_signal_threshold_reports_more_clients_not_fewer() {
    let at_74 = usig(CLI, &[Some(-74.0); 6]);
    let strict = ruleset_with_threshold("client_signal_dbm = -80.0");
    let loose = ruleset_with_threshold("client_signal_dbm = -70.0");
    assert!(
        signal_finding(&at_74, &strict.0).is_none(),
        "-80 must NOT name a -74 client"
    );
    assert!(
        signal_finding(&at_74, &loose.0).is_some(),
        "-70 must name a -74 client — raising the number reports more"
    );
    fs::remove_dir_all(&strict.1).ok();
    fs::remove_dir_all(&loose.1).ok();
}

/// Three separate reasons the rule cannot speak, each said out loud. Silence
/// here would read as "checked, and your coverage is fine" (I15/rule 3a).
#[test]
fn every_reason_the_coverage_rule_cannot_run_is_written_down() {
    let rs = Ruleset::embedded().unwrap();
    let reasons = |r: &Map<String, Value>, clock: Option<u64>| -> Vec<String> {
        run_rules(r, &rs, clock)
            .indeterminate
            .into_iter()
            .filter(|i| i.rule == "coverage.client_signal_sustained")
            .map(|i| i.reason)
            .collect()
    };

    // 1. the surface is absent entirely
    let none = Map::new();
    assert!(
        reasons(&none, Some(NOW))
            .iter()
            .any(|r| r.contains("absent, not quiet")),
        "{:?}",
        reasons(&none, Some(NOW))
    );
    // 2. no clock, so settled cannot be told from accumulating
    assert!(
        reasons(&usig(CLI, &[Some(-78.0); 6]), None)
            .iter()
            .any(|r| r.contains("no collection clock")),
    );
    // 3. too few hours to call anything sustained
    let short = reasons(&usig(CLI, &[Some(-78.0); 2]), Some(NOW));
    assert!(short.iter().any(|r| r.contains("at least 3")), "{short:?}");
    assert!(
        signal_finding(&usig(CLI, &[Some(-78.0); 2]), &rs).is_none(),
        "two hours were called sustained"
    );
}

/// A bucket with no `signal` is absent, never 0 dBm — which would be a
/// fabricated perfect signal and would drag every median upward. Measured on
/// this corpus: one client has both signal-bearing and signal-less hours, so
/// absence is not a synonym for "wired".
#[test]
fn a_signal_less_bucket_does_not_become_zero_dbm() {
    let rs = Ruleset::embedded().unwrap();
    let mixed = usig(CLI, &[Some(-78.0), None, Some(-79.0), None, Some(-77.0)]);
    let f = signal_finding(&mixed, &rs).expect("three real hours below threshold must fire");
    // Median of the THREE real readings, not of five with two zeros (which
    // would be 0.0 and would silence the finding entirely).
    assert!(f.summary.contains("median -78.0 dBm"), "{}", f.summary);
    assert!(
        f.summary.contains("3 settled hourly buckets"),
        "{}",
        f.summary
    );
}

/// A client is not a Device. An operator annotating their infrastructure must
/// not thereby accept findings about a guest's phone.
#[test]
fn a_client_finding_does_not_answer_to_the_site_annotation() {
    let (rs, dir) = ruleset_from_text(
        "[[context]]\nmatch = \"site\"\ntext = \"deployment reviewed\"\naccepted = true\n",
    );
    let mut report = run_rules(&usig(CLI, &[Some(-78.0); 6]), &rs, Some(NOW));
    assert!(actionable(&report) > 0);
    apply_context(&mut report, &rs);
    assert!(
        actionable(&report) > 0,
        "a site-wide annotation accepted a per-client finding"
    );
    fs::remove_dir_all(&dir).ok();
    // ...while the client's own MAC and name both reach it.
    for key in [CLI, "attic-sensor"] {
        let (rs, d) = ruleset_from_text(&format!(
            "[[context]]\nmatch = \"{key}\"\ntext = \"known far\"\naccepted = true\n"
        ));
        let mut r = run_rules(&usig(CLI, &[Some(-78.0); 6]), &rs, Some(NOW));
        apply_context(&mut r, &rs);
        assert_eq!(
            actionable(&r),
            0,
            "match = {key:?} did not reach the client"
        );
        fs::remove_dir_all(&d).ok();
    }
}

// ---------------------------------------------------------------------------
// check reads the log (I27)
// ---------------------------------------------------------------------------

fn input<'a>(
    stamp: &'a str,
    responses: &'a Map<String, Value>,
    clock: Option<u64>,
) -> uniscope::series::SeriesInput<'a> {
    uniscope::series::SeriesInput {
        stamp,
        integrity_hash: None,
        collected_at_ms: clock,
        responses,
        fetches: &[],
    }
}

/// THE POINT OF I27. A rule over the log grounds itself in more evidence than a
/// rule over one snapshot, and says so. Live: the retry medians moved from 24
/// settled buckets in 1 snapshot to 86 across 47.
#[test]
fn history_grounds_a_measurement_in_more_than_the_newest_snapshot() {
    let rs = Ruleset::embedded().unwrap();
    // TWELVE quiet hours, older than the newest snapshot's six hot ones. Twelve
    // is not arbitrary: with six hot hours the median only clears the threshold
    // once the quiet ones outnumber them. Six quiet hours would give a median
    // of 20.5%, which still fires.
    let older = hourly_at("ap1", &[1.0; 12], 24);
    // Newest: the last 6 hours, all hot.
    let newest = hourly("ap1", &[40.0; 6], false);

    // Newest alone fires: median 40%.
    let alone = run_rules(&newest, &rs, Some(NOW));
    let f = alone
        .findings
        .iter()
        .find(|f| f.rule == "capacity.ap_retry_share")
        .expect("40% must fire on the newest snapshot alone");
    assert!(f.summary.contains("median 40.0%"), "{}", f.summary);
    assert!(f.summary.contains("across 6 settled"), "{}", f.summary);

    // With the older snapshot in the log the median is over EIGHTEEN hours, and
    // twelve quiet ones pull it under the threshold. Same newest snapshot,
    // different answer, because the evidence is different — which is the entire
    // point of grounding a measurement in history.
    let log = vec![
        input("older", &older, Some(NOW)),
        input("newest", &newest, Some(NOW)),
    ];
    let over_log = uniscope::check::run_rules_over_log(&log, &rs);
    let g = over_log
        .findings
        .iter()
        .find(|f| f.rule == "capacity.ap_retry_share");
    assert!(
        g.is_none(),
        "twelve quiet hours did not dilute six hot ones: {:?}",
        g.map(|g| &g.summary)
    );

    // ...and when the whole log is hot, the finding names the WIDER corpus, not
    // just the newest snapshot. A reader must be able to see how much evidence
    // is behind the number.
    let older_hot = hourly_at("ap1", &[40.0; 12], 24);
    let hot_log = vec![
        input("older", &older_hot, Some(NOW)),
        input("newest", &newest, Some(NOW)),
    ];
    let h = uniscope::check::run_rules_over_log(&hot_log, &rs)
        .findings
        .into_iter()
        .find(|f| f.rule == "capacity.ap_retry_share")
        .expect("a uniformly hot log must fire");
    assert!(h.summary.contains("across 18 settled"), "{}", h.summary);
    assert!(
        h.evidence()
            .iter()
            .any(|e| e.name == "corpus" && e.value.contains("from 2 snapshot")),
        "the corpus was not stated: {:#?}",
        h.evidence()
    );
}

/// A PREDICATE must NOT see history. Config is a set value: an older snapshot
/// reports configuration no longer in force, and a governance rule that fired on
/// a channel you changed yesterday would be actively wrong.
///
/// Built on the real captured corpus, whose `na` radio on device-6 is the
/// deployment's sole "auto" — so the rule has something true to find, and the
/// question is only WHICH snapshot it looks at.
#[test]
fn a_predicate_reads_only_the_newest_snapshot() {
    let rs = Ruleset::embedded().unwrap();
    let with_radios = corpus();
    let mut without = Map::new();
    without.insert("stat_device".to_string(), json!({"data": []}));

    let fires = |log: &[uniscope::series::SeriesInput]| {
        uniscope::check::run_rules_over_log(log, &rs)
            .findings
            .iter()
            .any(|f| f.rule == "governance.channel_auto")
    };

    // Newest has no radios: the predicate must be silent even though an older
    // snapshot in the log plainly shows an auto radio.
    assert!(
        !fires(&[
            input("older", &with_radios, Some(NOW)),
            input("newest", &without, Some(NOW)),
        ]),
        "a predicate fired on configuration from an older snapshot"
    );
    // CONTROL, without which the assertion above proves nothing: the same rule
    // over the same two snapshots in the other order DOES fire.
    assert!(
        fires(&[
            input("older", &without, Some(NOW)),
            input("newest", &with_radios, Some(NOW)),
        ]),
        "the control did not fire, so the negative case above is vacuous"
    );
}

/// An empty log is a refusal, never a pass. "No snapshot to check" is not the
/// same fact as "a network with nothing wrong" (rule 3a).
#[test]
fn an_empty_log_refuses() {
    let report = uniscope::check::run_rules_over_log(&[], &Ruleset::embedded().unwrap());
    assert!(report.findings.is_empty());
    assert!(
        report
            .indeterminate
            .iter()
            .any(|i| i.reason.contains("log is empty")),
        "{:#?}",
        report.indeterminate
    );
}

// ---------------------------------------------------------------------------
// throughput.client_rate_concentrated_low
// ---------------------------------------------------------------------------

/// Samples of one client's PHY rate, one per snapshot, oldest first.
fn rates(mac: &str, kbps: &[f64]) -> Vec<Map<String, Value>> {
    kbps.iter()
        .map(|r| {
            let mut m = Map::new();
            m.insert(
                "stat_sta".to_string(),
                json!({"data": [{"mac": mac, "rx_rate": r, "name": "doorbell"}]}),
            );
            m
        })
        .collect()
}

fn rate_finding(samples: &[Map<String, Value>], rs: &Ruleset) -> Option<Finding> {
    let log: Vec<_> = samples
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    uniscope::check::run_rules_over_log(&log, rs)
        .findings
        .into_iter()
        .find(|f| f.rule == "throughput.client_rate_concentrated_low")
}

/// THE SHAPE OF THIS RULE IS THE FINDING. A client that is ALWAYS slow and one
/// that is merely idle when the snapshot lands produce the same single sample —
/// only the distribution separates them. Measured on a real corpus: 66 of 77
/// clients swing more than 1.5x, some by 136x.
#[test]
fn a_persistently_slow_client_is_reported_and_an_idle_one_is_not() {
    let rs = Ruleset::embedded().unwrap();
    // Pinned at 1 Mbps in every sample: real.
    let pinned = rates(CLI, &[1000.0; 12]);
    let f = rate_finding(&pinned, &rs).expect("a client slow in 12 of 12 samples must be named");
    assert_eq!(f.sle, SleClass::Throughput);
    assert!(f.summary.contains("12 of 12 samples"), "{}", f.summary);

    // Same LOW sample present, but the client is demonstrably fast most of the
    // time — an idle-sample artifact, not a slow client. This is the case the
    // previous design got wrong.
    let mut idle = vec![1000.0; 3];
    idle.extend(vec![600_000.0; 9]);
    assert!(
        rate_finding(&rates(CLI, &idle), &rs).is_none(),
        "an idle-sample artifact was reported as a slow client"
    );
}

/// It must NOT claim airtime cost. Airtime needs bytes and rate over the same
/// window; this build has no such pairing, so a slow client that moves nothing
/// is indistinguishable from one that saturates the cell. Multiplying one
/// rate sample by a day of bytes produces a confident table that is an
/// artifact of when the snapshot was taken.
#[test]
fn the_rate_rule_refuses_to_claim_airtime_cost() {
    let rs = Ruleset::embedded().unwrap();
    let f = rate_finding(&rates(CLI, &[1000.0; 12]), &rs).unwrap();
    let all = format!("{} {:?}", f.summary, f.evidence());
    assert!(
        all.contains("not a measurement of airtime"),
        "{}",
        f.summary
    );
    assert!(
        all.contains("no such pairing"),
        "the rule must say WHY it cannot cost this: {all}"
    );
    // Four undistinguished mechanisms, and a refusal to choose.
    assert!(
        f.summary.contains("CANNOT TELL THEM APART"),
        "{}",
        f.summary
    );
    // Info, not Warn: it must not drive the exit code, because the tool cannot
    // establish that a slow client is harming anything.
    assert_eq!(f.severity, Severity::Info);
}

/// A proportion needs more support than a median. Four-of-five is meaningless
/// over three points, so the rule refuses rather than reporting a ratio it
/// cannot stand behind.
#[test]
fn too_few_samples_to_call_a_distribution_is_a_refusal() {
    let rs = Ruleset::embedded().unwrap();
    let short = rates(CLI, &[1000.0; 4]);
    assert!(rate_finding(&short, &rs).is_none());
    let log: Vec<_> = short
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    assert!(
        uniscope::check::run_rules_over_log(&log, &rs)
            .indeterminate
            .iter()
            .any(|i| i.rule == "throughput.client_rate_concentrated_low"
                && i.reason.contains("too few")),
        "four samples were silently dropped instead of refused"
    );
}

/// A sampled point is an INSTANT. It must never claim to cover the interval to
/// the next sample — that would assert the client held this rate for an hour
/// when all we know is one frame.
#[test]
fn a_sampled_point_covers_no_interval() {
    let log: Vec<_> = rates(CLI, &[1000.0; 12]);
    let inputs: Vec<_> = log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let s = uniscope::series::build_from(&inputs, CLI, &uniscope::series::RATE_SPEC);
    assert_eq!(s.source, uniscope::series::SourceKind::SnapshotSampled);
    assert!(
        s.points.iter().all(|p| p.covered_secs.is_none()),
        "a point read claimed to cover a span"
    );
    assert!(
        s.points.iter().all(|p| p.in_progress == Some(false)),
        "a point read was reported as still accumulating"
    );
    assert!(
        s.notes.iter().any(|n| n.contains("ONE SAMPLE")),
        "{:?}",
        s.notes
    );
}

/// The catalog must not drift from what `run_rules` actually calls, or it
/// becomes a hand-maintained table that lies — which is worse than no catalog,
/// because an agent would trust it to answer "was X checked?".
///
/// Enforced by exhaustion over the real corpus: every rule id that appears in
/// any output must be in the catalog, and the catalog must not list ids that
/// never appear as either a finding or a refusal on inputs designed to trip
/// each one.
#[test]
fn the_rule_catalog_matches_the_rules_that_actually_run() {
    use std::collections::BTreeSet;
    let catalog: BTreeSet<&str> = uniscope::check::rule_catalog()
        .into_iter()
        .map(|r| r.id)
        .collect();
    assert_eq!(
        catalog.len(),
        36,
        "the rule catalog must contain 36 rules: {catalog:?}"
    );

    // Union of every rule id emitted across inputs chosen to exercise all of
    // them: the real device corpus, hourly AP buckets, hourly client buckets,
    // and client rate samples.
    let rs = Ruleset::embedded().unwrap();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut absorb = |report: uniscope::check::CheckReport| {
        for f in &report.findings {
            seen.insert(f.rule.to_string());
        }
        for i in &report.indeterminate {
            seen.insert(i.rule.to_string());
        }
    };
    absorb(run_rules(&corpus(), &rs, Some(NOW)));
    absorb(run_rules(&hourly("ap1", &[40.0; 6], false), &rs, Some(NOW)));
    absorb(run_rules(&usig(CLI, &[Some(-78.0); 6]), &rs, Some(NOW)));
    let rate_log: Vec<_> = rates(CLI, &[1000.0; 12]);
    let inputs: Vec<_> = rate_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    absorb(uniscope::check::run_rules_over_log(&inputs, &rs));
    // Exercise all four Phase 3A AP Health rules (uplink speed below max, port
    // speed renegotiation, self-relative CPU elevation, and device reboot).
    let ap_health_log: Vec<Map<String, Value>> = (0..12)
        .map(|i| {
            let cpu = if i < 9 { "10.0" } else { "45.0" };
            let port_speed = if i < 6 { 1000 } else { 100 };
            let uptime = if i < 6 { 10_000 + i * 3600 } else { 100 + (i - 6) * 3600 };
            let mut m = Map::new();
            m.insert(
                "stat_device".to_string(),
                json!({"data": [{
                    "mac": "02:00:00:00:aa:01",
                    "name": "lab-ap",
                    "state": 1,
                    "uptime": uptime,
                    "uplink": {"type": "wire", "up": true, "speed": 100, "max_speed": 1000},
                    "system-stats": {"cpu": cpu},
                    "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": port_speed}],
                    "vap_table": [{
                        "essid": "lab-ssid",
                        "radio_name": "wifi1",
                        "radio": "na",
                        "num_sta": 3,
                        "reasons_bar_chart": {"wifi_retries": 2},
                        "anomalies_bar_chart": {"high_wifi_retries": 0}
                    }]
                }]}),
            );
            m
        })
        .collect();
    let ap_health_inputs: Vec<_> = ap_health_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "h",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let ap_health_report = uniscope::check::run_rules_over_log(&ap_health_inputs, &rs);
    for rule in [
        "ap_health.uplink_speed_below_max",
        "ap_health.port_speed_renegotiated",
        "ap_health.cpu_elevated_above_baseline",
        "ap_health.device_reboot_observed",
        "ap_health.vap_anomalies_persistent",
    ] {
        assert!(
            ap_health_report.findings.iter().any(|f| f.rule == rule),
            "catalog exercise fixture did not fire {rule}: {:#?}",
            ap_health_report.findings
        );
    }
    absorb(ap_health_report);
    // Exercise all four Phase 3B RF rules (width_not_in_effect, min_rssi_active,
    // band_2g_overlap_risk, and airtime_not_self_sustained).
    let rf_log: Vec<Map<String, Value>> = (0..6)
        .map(|_| {
            let mut m = Map::new();
            m.insert(
                "stat_device".to_string(),
                json!({"data": [{
                    "mac": "02:00:00:00:bb:01",
                    "name": "rf-lab-ap",
                    "uplink": {"type": "wire"},
                    "radio_table": [{
                        "name": "wifi0",
                        "radio": "ng",
                        "channel": 3,
                        "ht": 40,
                        "min_rssi_enabled": true,
                        "min_rssi": -70
                    }],
                    "radio_table_stats": [{
                        "name": "wifi0",
                        "radio": "ng",
                        "channel": 3,
                        "bw": 20,
                        "cu_total": 55,
                        "cu_self_rx": 5,
                        "cu_self_tx": 5
                    }]
                }]}),
            );
            m
        })
        .collect();
    let rf_inputs: Vec<_> = rf_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "rf",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let rf_report = uniscope::check::run_rules_over_log(&rf_inputs, &rs);
    for rule in [
        "governance.width_not_in_effect",
        "governance.min_rssi_active",
        "governance.band_2g_overlap_risk",
        "capacity.airtime_not_self_sustained",
    ] {
        assert!(
            rf_report.findings.iter().any(|f| f.rule == rule),
            "catalog exercise fixture did not fire {rule}: {:#?}",
            rf_report.findings
        );
    }
    absorb(rf_report);
    // `collector_coverage` is invoked by the CLI rather than by `run_rules`,
    // because it reads the snapshot header and reachability matrix rather than
    // the responses. It is a real rule an operator sees, so the catalog is right
    // to list it and this test has to reach it the same way the CLI does.
    let mut bare = uniscope::log::Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".to_string(),
        controller: uniscope::log::ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: None,
        },
        collected_at_ms: Some(NOW),
        duration_ms: 1,
        drift_hash: "0".to_string(),
        drift_basis: uniscope::log::drift_basis(&rs),
        withheld: std::collections::BTreeMap::new(),
        fetches: vec![],
        responses: Map::new(),
    };
    bare.fetches.clear();
    if let Some(f) = uniscope::check::collector_coverage(&bare) {
        seen.insert(f.rule.to_string());
    }
    let failed_run = [uniscope::events::CollectorRun {
        ts_ms: Some(NOW),
        mode: "snapshot".to_string(),
        ok: false,
        error: Some("connection timed out".to_string()),
    }];
    if let Some(f) = uniscope::check::collector_transport_health(&failed_run, 0) {
        seen.insert(f.rule.to_string());
    }
    // Exercise CLI-wired `governance.dfs_radar_recurring`.
    let mut dfs_report = uniscope::check::CheckReport::default();
    let dfs_stream = uniscope::events::FilteredEventStream {
        events: vec![
            uniscope::events::StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: Some(NOW),
                id: "r1".to_string(),
                ts_ms: NOW - 2 * HR,
                record: json!({
                    "id": "r1",
                    "timestamp": NOW - 2 * HR,
                    "key": "AP_DETECTED_RADAR_V2",
                    "parameters": {
                        "DEVICE": {"id": "02:00:00:00:aa:01"},
                        "CHANNEL": {"id": "100"}
                    }
                }),
            },
            uniscope::events::StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: Some(NOW),
                id: "r2".to_string(),
                ts_ms: NOW - HR,
                record: json!({
                    "id": "r2",
                    "timestamp": NOW - HR,
                    "key": "AP_DETECTED_RADAR_V2",
                    "parameters": {
                        "DEVICE": {"id": "02:00:00:00:aa:01"},
                        "CHANNEL": {"id": "100"}
                    }
                }),
            },
        ],
        gaps: 0,
        anomalies: 0,
    };
    uniscope::check::dfs_radar_recurring(
        &mut dfs_report,
        Some(&dfs_stream),
        &std::collections::BTreeMap::new(),
    );
    assert!(
        dfs_report
            .findings
            .iter()
            .any(|f| f.rule == "governance.dfs_radar_recurring")
    );
    for f in &dfs_report.findings {
        seen.insert(f.rule.to_string());
    }

    // Exercise CLI-wired `roaming.client_ping_pong` and `roaming.client_roam_sticky_or_degraded`.
    let mut roam_report = uniscope::check::CheckReport::default();
    let roam_events: Vec<uniscope::events::StreamLine> = (0..5u64)
        .map(|i| {
            let (from_ap, to_ap) = if i % 2 == 0 {
                ("02:00:00:00:aa:01", "02:00:00:00:aa:02")
            } else {
                ("02:00:00:00:aa:02", "02:00:00:00:aa:01")
            };
            let ts = NOW - (5 - i) * 60_000;
            uniscope::events::StreamLine::Event {
                surface: "all".to_string(),
                synced_at_ms: Some(NOW),
                id: format!("roam-{i}"),
                ts_ms: ts,
                record: json!({
                    "id": format!("roam-{i}"),
                    "timestamp": ts,
                    "key": "CLIENT_ROAMED_2",
                    "parameters": {
                        "CLIENT": {"id": CLI, "name": "test-phone"},
                        "DEVICE_FROM": {"id": from_ap},
                        "DEVICE_TO": {"id": to_ap},
                        "PREVIOUS_SIGNAL_STRENGTH": {"name": "-80"},
                        "SIGNAL_STRENGTH": {"name": "-86"}
                    }
                }),
            }
        })
        .collect();
    let roam_stream = uniscope::events::FilteredEventStream {
        events: roam_events,
        gaps: 0,
        anomalies: 0,
    };
    uniscope::check::roaming_event_rules(
        &mut roam_report,
        Some(&roam_stream),
        &rs,
        &std::collections::BTreeMap::new(),
        &std::collections::BTreeMap::new(),
    );
    for rule in [
        "roaming.client_ping_pong",
        "roaming.client_roam_sticky_or_degraded",
    ] {
        assert!(
            roam_report.findings.iter().any(|f| f.rule == rule),
            "catalog exercise fixture did not fire {rule}: {:#?}",
            roam_report.findings
        );
    }
    for f in &roam_report.findings {
        seen.insert(f.rule.to_string());
    }

    // `check` is the framework's own id for a log-level refusal, not a rule.
    seen.remove("check");

    let missing: Vec<_> = seen
        .iter()
        .filter(|r| !catalog.contains(r.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "these rules ran but are absent from the catalog, so `--list-rules` \
         would tell an operator they are not checked: {missing:?}"
    );
    let never_seen: Vec<_> = catalog
        .iter()
        .filter(|r| !seen.contains(**r))
        .copied()
        .collect();
    assert!(
        never_seen.is_empty(),
        "the catalog claims rules that produced no output on inputs built to \
         trip every one — either the claim is false or this test needs a \
         fixture for them: {never_seen:?}"
    );
}

/// `--list-rules` is a CAPABILITY manifest and must not be sold as an execution
/// record. Its first footer claimed "a rule present but silent was checked" — an
/// epistemic guarantee a three-command control disproved, because the list
/// prints identically against a log that does not exist.
///
/// That is a probe that cannot fail (rule 2a), shipped in the same session that
/// added tests against exactly that pathology. The execution record is
/// `rules_evaluated`, recorded BY the rules.
#[test]
fn the_execution_record_is_not_the_capability_manifest() {
    let rs = Ruleset::embedded().unwrap();
    let catalog: Vec<&str> = uniscope::check::rule_catalog()
        .into_iter()
        .map(|r| r.id)
        .collect();

    // A log with only device rows: the predicates run, the hourly measurement
    // rules cannot, and the report must say so rather than staying silent.
    let report = run_rules(&corpus(), &rs, Some(NOW));
    let ran = &report.rules_evaluated;
    assert!(
        ran.contains("governance.channel_auto"),
        "a predicate that ran was not recorded"
    );
    let unrun: Vec<&&str> = catalog.iter().filter(|id| !ran.contains(**id)).collect();
    assert!(
        !unrun.is_empty(),
        "every catalogued rule claims to have run on a device-only log, which \
         would make the record as useless as the manifest it replaces"
    );

    // The manifest is CONSTANT — that is the property that disqualifies it as an
    // execution record, and pinning it stops anyone re-deriving the false claim.
    let empty = run_rules(&Map::new(), &rs, Some(NOW));
    assert_eq!(
        uniscope::check::rule_catalog().len(),
        catalog.len(),
        "the manifest varied with input; it is meant to be capability, not history"
    );
    assert!(
        empty.rules_evaluated.is_empty(),
        "an empty log recorded refused rules as evaluated: {:?}",
        empty.rules_evaluated
    );
    // Clockless stat/sta snapshots cannot place samples in time and must not
    // record `throughput.client_rate_concentrated_low` as evaluated.
    let mut clockless_sta = Map::new();
    clockless_sta.insert(
        "stat_sta".to_string(),
        json!({"data": [{"mac": CLI, "rx_rate": 1000.0}]}),
    );
    let clockless_report = run_rules(&clockless_sta, &rs, None);
    assert!(
        !clockless_report
            .rules_evaluated
            .contains("throughput.client_rate_concentrated_low"),
        "clockless stat/sta recorded rate rule as evaluated: {:?}",
        clockless_report.rules_evaluated
    );

    // An optimizer object with neither `enabled` nor `auto_enabled` refuses
    // Indeterminate and must NOT record `governance.optimizer_state` as evaluated.
    let mut empty_ai = Map::new();
    empty_ai.insert(
        "get_setting".to_string(),
        json!({"data": [{"key": "radio_ai"}]}),
    );
    let ai_report = run_rules(&empty_ai, &rs, Some(NOW));
    assert!(
        !ai_report
            .rules_evaluated
            .contains("governance.optimizer_state"),
        "refused optimizer rule claimed to have evaluated: {:?}",
        ai_report.rules_evaluated
    );

    // Radios lacking config (telemetry-only) or pinned radios lacking stats/channel
    // refuse Indeterminate and must NOT claim to have evaluated the radio rules.
    let mut stats_only = Map::new();
    stats_only.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": "aa:bb:cc:dd:ee:01", "radio_table": [], "radio_table_stats": [{"name": "wifi0", "channel": 11}]}]}),
    );
    let r_stats_only = run_rules(&stats_only, &rs, Some(NOW));
    assert!(
        !r_stats_only
            .rules_evaluated
            .contains("governance.channel_auto"),
        "missing-config refusal claimed channel_auto evaluated: {:?}",
        r_stats_only.rules_evaluated
    );
    assert!(
        !r_stats_only
            .rules_evaluated
            .contains("governance.channel_not_in_effect"),
        "missing-config refusal claimed channel_not_in_effect evaluated: {:?}",
        r_stats_only.rules_evaluated
    );

    let mut pinned_no_stats = Map::new();
    pinned_no_stats.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": "aa:bb:cc:dd:ee:01", "radio_table": [{"name": "wifi0", "channel": 11}], "radio_table_stats": []}]}),
    );
    let r_no_stats = run_rules(&pinned_no_stats, &rs, Some(NOW));
    assert!(
        r_no_stats
            .rules_evaluated
            .contains("governance.channel_auto"),
        "pinned radio should evaluate channel_auto"
    );
    assert!(
        !r_no_stats
            .rules_evaluated
            .contains("governance.channel_not_in_effect"),
        "missing-stats refusal claimed channel_not_in_effect evaluated: {:?}",
        r_no_stats.rules_evaluated
    );
}

#[test]
fn sampled_rate_rule_never_mislables_samples_as_settled_buckets() {
    let rs = Ruleset::embedded().unwrap();
    // 10 snapshots spaced 30 SECONDS apart (sub-minute cadence) at 1000 kbps:
    // fires throughput.client_rate_concentrated_low.
    let rate_log = rates(CLI, &[1000.0; 10]);
    let inputs: Vec<_> = rate_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * 30_000),
            responses: r,
            fetches: &[],
        })
        .collect();
    let report = uniscope::check::run_rules_over_log(&inputs, &rs);
    let f = report
        .findings
        .iter()
        .find(|f| f.rule == "throughput.client_rate_concentrated_low")
        .expect("rate rule should fire");
    let corpus = f
        .evidence()
        .iter()
        .find(|e| e.name == "corpus")
        .expect("corpus evidence");
    assert!(
        corpus.value.contains("sample(s)") && corpus.value.contains("30-second"),
        "unexpected sampled corpus line: {}",
        corpus.value
    );
    assert!(
        !corpus.value.contains("bucket") && !corpus.value.contains("0-minute"),
        "sampled rule mislabeled points as buckets or 0-minute: {}",
        corpus.value
    );

    // Too few samples (3 < 8): Indeterminate reason must say "usable samples",
    // not "settled buckets".
    let short = uniscope::check::run_rules_over_log(&inputs[..3], &rs);
    let indet = short
        .indeterminate
        .iter()
        .find(|i| i.rule == "throughput.client_rate_concentrated_low")
        .expect("short rate log should be indeterminate");
    assert!(
        indet.reason.contains("usable samples"),
        "unexpected short-rate reason: {}",
        indet.reason
    );
    assert!(
        !indet.reason.contains("bucket"),
        "sampled refusal called samples buckets: {}",
        indet.reason
    );
}

#[test]
fn clockless_newest_snapshot_does_not_blind_clocked_hourly_history() {
    let rs = Ruleset::embedded().unwrap();
    let mut clocked_resp = hourly("ap1", &[35.0; 6], false);
    for (k, v) in usig(CLI, &[Some(-80.0); 6]) {
        clocked_resp.insert(k, v);
    }
    let newest_clockless = Map::new();
    let history = [
        uniscope::series::SeriesInput {
            stamp: "2026-08-30T00-00-00Z",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &clocked_resp,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "clock-unavailable",
            integrity_hash: None,
            collected_at_ms: None,
            responses: &newest_clockless,
            fetches: &[],
        },
    ];
    let report = uniscope::check::run_rules_over_log(&history, &rs);
    let cap = report
        .findings
        .iter()
        .find(|f| f.rule == "capacity.ap_retry_share")
        .expect("clocked hourly AP history was blinded by clockless newest snapshot");
    assert!(
        cap.evidence().iter().any(|e| e.name == "window span"),
        "capacity finding missing window span evidence"
    );
    let cov = report
        .findings
        .iter()
        .find(|f| f.rule == "coverage.client_signal_sustained")
        .expect("clocked hourly client signal history was blinded by clockless newest snapshot");
    assert!(
        cov.evidence().iter().any(|e| e.name == "window span"),
        "coverage finding missing window span evidence"
    );
}

#[test]
#[should_panic(expected = "I13/T4: a finding requires a non-empty falsifier")]
fn finding_new_rejects_blank_falsifier() {
    use uniscope::check::{Evidence, Subject};
    let _ = Finding::new(
        "test.rule",
        SleClass::Meta,
        Severity::Info,
        Confidence::High,
        Subject::Site {
            scope: "test".to_string(),
        },
        "measured fact".to_string(),
        Evidence {
            name: "k".to_string(),
            value: "v".to_string(),
            source: "test".to_string(),
        },
        vec![],
        "   ".to_string(),
    );
}

#[test]
fn ap_health_uplink_speed_below_max_acceptance_and_controls() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Wired up=true 100 < 1000 -> Warn / Medium / ApHealth.
    let mut degraded = Map::new();
    degraded.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:aa:01",
            "name": "office-ap",
            "uplink": {"type": "wire", "up": true, "speed": 100, "max_speed": 1000}
        }]}),
    );
    let r = run_rules(&degraded, &rs, Some(NOW));
    assert!(
        r.rules_evaluated
            .contains("ap_health.uplink_speed_below_max")
    );
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.uplink_speed_below_max")
        .expect("expected uplink_speed_below_max finding");
    assert_eq!(f.sle, SleClass::ApHealth);
    assert_eq!(f.severity, Severity::Warn);
    assert_eq!(f.confidence, Confidence::Medium);
    assert_eq!(
        serde_json::to_value(f.sle).unwrap(),
        json!("ap_health"),
        "SleClass::ApHealth must serialize as \"ap_health\""
    );
    assert!(f.summary.contains("100 Mbps") && f.summary.contains("1000 Mbps"));
    assert!(
        f.summary.contains("local") && f.summary.contains("SFP"),
        "expected local-ceiling / peer-capability framing: {}",
        f.summary
    );
    assert!(
        f.falsifier.contains("link partner") && f.falsifier.contains("100 Mbps"),
        "expected actual falsifier rather than remediation: {}",
        f.falsifier
    );

    // 2. Wired up=true 1000 == 1000 -> silent, evaluated.
    let mut healthy = Map::new();
    healthy.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:aa:01",
            "name": "office-ap",
            "uplink": {"type": "wire", "up": true, "speed": 1000, "max_speed": 1000}
        }]}),
    );
    let r = run_rules(&healthy, &rs, Some(NOW));
    assert!(
        r.rules_evaluated
            .contains("ap_health.uplink_speed_below_max")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.uplink_speed_below_max")
    );
    assert!(
        !r.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.uplink_speed_below_max")
    );

    // 3. Wireless mesh child with None speed -> silent, NO Indeterminate, evaluated.
    let mut mesh = Map::new();
    mesh.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:07:93",
            "name": "mesh-child",
            "uplink": {"type": "wireless", "up": true}
        }]}),
    );
    let r = run_rules(&mesh, &rs, Some(NOW));
    assert!(
        r.rules_evaluated
            .contains("ap_health.uplink_speed_below_max")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.uplink_speed_below_max")
    );
    assert!(
        !r.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.uplink_speed_below_max")
    );

    // 4. Wired device missing speed/max_speed -> Indeterminate, NOT in rules_evaluated.
    let mut missing = Map::new();
    missing.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:aa:02",
            "name": "mystery-ap",
            "uplink": {"type": "wire", "up": true, "speed": 100}
        }]}),
    );
    let r = run_rules(&missing, &rs, Some(NOW));
    assert!(
        !r.rules_evaluated
            .contains("ap_health.uplink_speed_below_max")
    );
    assert!(
        r.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.uplink_speed_below_max")
    );

    // 5. Wired uplink down (up: false, speed: 10, max_speed: 10000), absent `up`,
    //    and impossible up: true with speed: 0 must NOT fire; emit Indeterminate
    //    and do NOT mark evaluated.
    for uplink in [
        json!({"type": "wire", "up": false, "speed": 10, "max_speed": 10000}),
        json!({"type": "wire", "speed": 100, "max_speed": 1000}),
        json!({"type": "wire", "up": true, "speed": 0, "max_speed": 1000}),
    ] {
        let mut down = Map::new();
        down.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:aa:03",
                "name": "down-uplink-ap",
                "uplink": uplink
            }]}),
        );
        let r = run_rules(&down, &rs, Some(NOW));
        assert!(
            !r.findings
                .iter()
                .any(|f| f.rule == "ap_health.uplink_speed_below_max"),
            "down/zero wired uplink must not fire uplink_speed_below_max"
        );
        assert!(
            !r.rules_evaluated
                .contains("ap_health.uplink_speed_below_max"),
            "down/zero wired uplink must not mark rule evaluated"
        );
        assert!(
            r.indeterminate
                .iter()
                .any(|i| i.rule == "ap_health.uplink_speed_below_max"),
            "down/zero wired uplink must emit Indeterminate"
        );
    }
}

#[test]
fn ap_health_port_speed_renegotiated_acceptance_and_down_port_controls() {
    let rs = Ruleset::embedded().unwrap();
    let snap_with_port = |up: bool, speed: u64| {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:03:c2",
                "name": "gateway",
                "port_table": [{"port_idx": 2, "name": "Port 2", "up": up, "speed": speed}]
            }]}),
        );
        m
    };

    // 1. up: true 1000 -> up: true 100 => Info / Medium / ApHealth.
    let log = [snap_with_port(true, 1000), snap_with_port(true, 100)];
    let inputs: Vec<_> = log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: if i == 0 { "s1" } else { "s2" },
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&inputs, &rs);
    assert!(
        r.rules_evaluated
            .contains("ap_health.port_speed_renegotiated")
    );
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.port_speed_renegotiated")
        .expect("expected port_speed_renegotiated finding");
    assert_eq!(f.sle, SleClass::ApHealth);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(f.summary.contains("1000 Mbps") && f.summary.contains("100 Mbps"));

    // 2. Anti-acceptance (a gateway and an access point): up: true 1000 -> up: false 10 or 0 must NOT fire.
    for down_speed in [10u64, 0u64] {
        let log = [
            snap_with_port(true, 1000),
            snap_with_port(false, down_speed),
        ];
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "s",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        let r = uniscope::check::run_rules_over_log(&inputs, &rs);
        assert!(
            !r.findings
                .iter()
                .any(|f| f.rule == "ap_health.port_speed_renegotiated"),
            "down port with speed {down_speed} falsely fired port_speed_renegotiated"
        );
    }

    // 3. Anti-acceptance: steady up: true 100 Mbps must NOT fire.
    let steady_log = [snap_with_port(true, 100), snap_with_port(true, 100)];
    let steady_inputs: Vec<_> = steady_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&steady_inputs, &rs);
    assert!(
        r.rules_evaluated
            .contains("ap_health.port_speed_renegotiated")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.port_speed_renegotiated")
    );

    // 4. Missing port_table across clocked snapshots -> site-level Indeterminate.
    let no_ports = Map::new();
    let r = run_rules(&no_ports, &rs, Some(NOW));
    assert!(
        !r.rules_evaluated
            .contains("ap_health.port_speed_renegotiated")
    );
    assert!(
        r.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.port_speed_renegotiated")
    );

    // 5. Rule 3a readiness gate: 2+ snapshots carrying port_table rows where ports
    //    lack up/speed (or report up: true, speed: 0) must emit Indeterminate and
    //    NOT mark RULE_PORT_RENEGOTIATED evaluated.
    let incomplete_port_snap = |entry: Value| {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:03:c2",
                "name": "gateway",
                "port_table": [entry]
            }]}),
        );
        m
    };
    for bad_entry in [
        json!({"port_idx": 2, "name": "Port 2"}),
        json!({"port_idx": 2, "name": "Port 2", "up": true, "speed": 0}),
    ] {
        let log = [
            incomplete_port_snap(bad_entry.clone()),
            incomplete_port_snap(bad_entry),
        ];
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "s",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        let r = uniscope::check::run_rules_over_log(&inputs, &rs);
        assert!(
            !r.rules_evaluated
                .contains("ap_health.port_speed_renegotiated"),
            "port_table without 2+ valid up/speed>0 observations must not mark rule evaluated"
        );
        assert!(
            r.indeterminate
                .iter()
                .any(|i| i.rule == "ap_health.port_speed_renegotiated"),
            "port_table without 2+ valid up/speed>0 observations must emit Indeterminate"
        );
    }

    // 6. Multi-gig latest downward step + recovered WoL speed visibility + no EEE claim:
    //    1000 -> 100 -> 2500 -> 1000 must report 2500 -> 1000 (not shadowed by 1000 -> 100)
    //    with a 2500 Mbps falsifier; and 1000 -> 100 -> 1000 must surface latest 1000 Mbps.
    let multi_gig_log = [
        snap_with_port(true, 1000),
        snap_with_port(true, 100),
        snap_with_port(true, 2500),
        snap_with_port(true, 1000),
    ];
    let multi_gig_inputs: Vec<_> = multi_gig_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&multi_gig_inputs, &rs);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.port_speed_renegotiated")
        .expect("multi-gig drop should fire");
    assert!(
        f.summary.contains("2500 Mbps to 1000 Mbps"),
        "later 2500 -> 1000 drop was shadowed by earlier 1000 -> 100: {}",
        f.summary
    );
    assert!(
        !f.summary.contains("Energy-Efficient Ethernet") && f.summary.contains("Wake-on-LAN"),
        "summary must attribute sleep downshift to Wake-on-LAN/ACPI, not EEE: {}",
        f.summary
    );
    assert!(
        f.falsifier.contains("an active 2500 Mbps-capable peer"),
        "falsifier must parameterize peer speed instead of hardcoding gigabit: {}",
        f.falsifier
    );

    let recovered_log = [
        snap_with_port(true, 1000),
        snap_with_port(true, 100),
        snap_with_port(true, 1000),
    ];
    let recovered_inputs: Vec<_> = recovered_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&recovered_inputs, &rs);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.port_speed_renegotiated")
        .expect("recovered WoL drop should fire");
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name.contains("latest observed") && e.value.contains("1000 Mbps")),
        "recovered speed must be visible in evidence: {:#?}",
        f.evidence()
    );
}

#[test]
fn ap_health_cpu_elevated_above_baseline_self_relative_and_threshold_overlay() {
    let rs = Ruleset::embedded().unwrap();
    let cpu_log = |mac: &str, name: &str, values: &[f64]| -> Vec<Map<String, Value>> {
        values
            .iter()
            .map(|v| {
                let mut m = Map::new();
                m.insert(
                    "stat_device".to_string(),
                    json!({"data": [{
                        "mac": mac,
                        "name": name,
                        "system-stats": {"cpu": format!("{v:.1}")}
                    }]}),
                );
                m
            })
            .collect()
    };
    let run_cpu = |log: &[Map<String, Value>], ruleset: &Ruleset| {
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "s",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        uniscope::check::run_rules_over_log(&inputs, ruleset)
    };

    // 1. 10%-baseline AP rises to 40% (+30 pp >= 25 pp) -> fires Warn / Medium / ApHealth.
    let ap_vals = [
        10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 40.0, 40.0, 40.0,
    ];
    let ap_log = cpu_log("02:00:00:00:01:e8", "living-ap", &ap_vals);
    let r = run_cpu(&ap_log, &rs);
    assert!(
        r.rules_evaluated
            .contains("ap_health.cpu_elevated_above_baseline")
    );
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.cpu_elevated_above_baseline")
        .expect("10% -> 40% AP should fire");
    assert_eq!(f.sle, SleClass::ApHealth);
    assert_eq!(f.severity, Severity::Warn);
    assert_eq!(f.confidence, Confidence::Medium);
    assert!(f.summary.contains("thresholds.cpu_baseline_delta_pct"));

    // 2. 57%-baseline switch rises to 85% (+28 pp >= 25 pp) -> fires.
    let sw_rise_vals = [
        57.0, 57.0, 57.0, 57.0, 57.0, 57.0, 57.0, 57.0, 57.0, 85.0, 85.0, 85.0,
    ];
    let sw_rise_log = cpu_log("02:00:00:00:05:3e", "core-switch", &sw_rise_vals);
    let r = run_cpu(&sw_rise_log, &rs);
    assert!(
        r.findings
            .iter()
            .any(|f| f.rule == "ap_health.cpu_elevated_above_baseline")
    );

    // 3. Anti-acceptance (deletion test): steady 57%-idling switch must NOT fire!
    let sw_steady_vals = [57.0; 12];
    let sw_steady_log = cpu_log("02:00:00:00:05:3e", "core-switch", &sw_steady_vals);
    let r = run_cpu(&sw_steady_log, &rs);
    assert!(
        r.rules_evaluated
            .contains("ap_health.cpu_elevated_above_baseline")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.cpu_elevated_above_baseline"),
        "steady 57%-idling switch falsely fired cpu_elevated_above_baseline"
    );

    // 4. Overlay threshold: raising cpu_baseline_delta_pct to 35.0 suppresses +30 pp rise.
    let dir = common::unique_scratch("cpuoverlay");
    let path = dir.join("c.toml");
    fs::write(&path, "[thresholds]\ncpu_baseline_delta_pct = 35.0\n").unwrap();
    let raised = Ruleset::load(Some(&path)).unwrap();
    let r = run_cpu(&ap_log, &raised);
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.cpu_elevated_above_baseline"),
        "raising cpu_baseline_delta_pct to 35.0 should suppress a +30 pp rise"
    );
    fs::remove_dir_all(&dir).ok();

    // 5. < 12 samples -> Indeterminate naming sample count vs 12 needed.
    let short_log = cpu_log("02:00:00:00:01:e8", "living-ap", &[10.0; 5]);
    let r = run_cpu(&short_log, &rs);
    assert!(
        !r.rules_evaluated
            .contains("ap_health.cpu_elevated_above_baseline")
    );
    let ind = r
        .indeterminate
        .iter()
        .find(|i| i.rule == "ap_health.cpu_elevated_above_baseline")
        .expect("expected Indeterminate for < 12 CPU samples");
    assert!(
        ind.reason.contains('5') && ind.reason.contains("12"),
        "{}",
        ind.reason
    );

    // 6. Exact equality boundary: delta == delta_threshold (35.0 - 10.0 == 25.0) MUST fire
    //    (kills `<` vs `<=` mutation), while 24.9 pp stays quiet.
    let exact_vals = [
        10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 35.0, 35.0, 35.0,
    ];
    let exact_log = cpu_log("02:00:00:00:01:e8", "living-ap", &exact_vals);
    let r = run_cpu(&exact_log, &rs);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.cpu_elevated_above_baseline")
        .expect("exact boundary delta == 25.0 must fire cpu_elevated_above_baseline");
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name == "baseline caveat" && e.value.contains("baseline contamination")),
        "expected baseline-contamination caveat in evidence: {:#?}",
        f.evidence()
    );
    assert!(
        f.falsifier.contains("sys_stats.loadavg_15"),
        "expected sys_stats.loadavg_15 in falsifier: {}",
        f.falsifier
    );

    let below_vals = [
        10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 10.0, 34.9, 34.9, 34.9,
    ];
    let below_log = cpu_log("02:00:00:00:01:e8", "living-ap", &below_vals);
    let r = run_cpu(&below_log, &rs);
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.cpu_elevated_above_baseline"),
        "delta 24.9 < 25.0 must stay quiet"
    );
}

#[test]
fn ap_health_device_reboot_observed_severity_and_monotonic_control() {
    let rs = Ruleset::embedded().unwrap();
    let uptime_log = |uptimes: &[u64]| -> Vec<Map<String, Value>> {
        uptimes
            .iter()
            .map(|u| {
                let mut m = Map::new();
                m.insert(
                    "stat_device".to_string(),
                    json!({"data": [{"mac": "02:00:00:00:01:e8", "name": "ap1", "state": 1, "uptime": u}]}),
                );
                m
            })
            .collect()
    };
    let run_uptimes = |uptimes: &[u64]| {
        let log = uptime_log(uptimes);
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "s",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        uniscope::check::run_rules_over_log(&inputs, &rs)
    };

    // 1. 1 uptime drop -> Info / High / ApHealth.
    let r = run_uptimes(&[10_000, 13_600, 500, 4_100]);
    assert!(
        r.rules_evaluated
            .contains("ap_health.device_reboot_observed")
    );
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.device_reboot_observed")
        .expect("1 reboot should fire");
    assert_eq!(f.sle, SleClass::ApHealth);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.confidence, Confidence::High);

    // 2. 2 uptime drops -> Warn / High / ApHealth.
    let r = run_uptimes(&[10_000, 500, 4_100, 120]);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.device_reboot_observed")
        .expect("2 reboots should fire");
    assert_eq!(f.severity, Severity::Warn);
    assert_eq!(f.confidence, Confidence::High);

    // 3. Monotonically increasing uptime -> silent, evaluated.
    let r = run_uptimes(&[10_000, 13_600, 17_200]);
    assert!(
        r.rules_evaluated
            .contains("ap_health.device_reboot_observed")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.device_reboot_observed")
    );

    // 4. < 2 clocked snapshots -> Indeterminate.
    let r = run_uptimes(&[10_000]);
    assert!(
        !r.rules_evaluated
            .contains("ap_health.device_reboot_observed")
    );
    assert!(
        r.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.device_reboot_observed")
    );

    // 5. Offline disconnect (`state: 0`, whether `uptime: 0` or stale non-zero
    //    `uptime: 500`) must be ignored and NOT fire a reboot.
    for offline_uptime in [0u64, 500u64] {
        let offline_rows = [
            json!({"mac": "02:00:00:00:01:e8", "name": "ap1", "state": 1, "uptime": 10_000}),
            json!({"mac": "02:00:00:00:01:e8", "name": "ap1", "state": 0, "uptime": offline_uptime}),
            json!({"mac": "02:00:00:00:01:e8", "name": "ap1", "state": 1, "uptime": 17_200}),
        ];
        let offline_log: Vec<Map<String, Value>> = offline_rows
            .into_iter()
            .map(|row| {
                let mut m = Map::new();
                m.insert("stat_device".to_string(), json!({"data": [row]}));
                m
            })
            .collect();
        let offline_inputs: Vec<_> = offline_log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "s",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        let r = uniscope::check::run_rules_over_log(&offline_inputs, &rs);
        assert!(
            r.rules_evaluated
                .contains("ap_health.device_reboot_observed")
        );
        assert!(
            !r.findings
                .iter()
                .any(|f| f.rule == "ap_health.device_reboot_observed"),
            "offline state=0, uptime={offline_uptime} disconnect falsely fired device_reboot_observed"
        );
    }

    // 6. Jitter tolerance: a 30-second backward step (< 120s) must be ignored,
    //    while an exact 120-second drop (>= 120s) fires.
    let r_jitter = run_uptimes(&[10_000, 9_970, 13_570]);
    assert!(
        !r_jitter
            .findings
            .iter()
            .any(|f| f.rule == "ap_health.device_reboot_observed"),
        "30s inform extrapolation jitter falsely fired device_reboot_observed"
    );

    let r_exact = run_uptimes(&[10_000, 9_880]);
    let f_exact = r_exact
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.device_reboot_observed")
        .expect("120s uptime drop at tolerance boundary should fire");
    assert!(
        f_exact.falsifier.contains("version")
            && f_exact.falsifier.contains("events/all.jsonl")
            && f_exact
                .falsifier
                .contains("snapshot_interval > prev_uptime"),
        "falsifier must cite snapshot-delta version, events/all.jsonl, and gap blind spot: {}",
        f_exact.falsifier
    );

    // 7. Missing `state` (`None`) with positive dropping `uptime` must NEVER be
    //    treated as affirmative online (`state == 1`) state — no reboot finding
    //    and counted as unassessable (Indeterminate).
    let missing_state_rows = [
        json!({"mac": "02:00:00:00:01:e8", "name": "ap-nostate", "uptime": 10_000}),
        json!({"mac": "02:00:00:00:01:e8", "name": "ap-nostate", "uptime": 500}),
        json!({"mac": "02:00:00:00:01:e8", "name": "ap-nostate", "uptime": 100}),
    ];
    let missing_state_log: Vec<Map<String, Value>> = missing_state_rows
        .into_iter()
        .map(|row| {
            let mut m = Map::new();
            m.insert("stat_device".to_string(), json!({"data": [row]}));
            m
        })
        .collect();
    let missing_state_inputs: Vec<_> = missing_state_log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r_nostate = uniscope::check::run_rules_over_log(&missing_state_inputs, &rs);
    assert!(
        !r_nostate
            .rules_evaluated
            .contains("ap_health.device_reboot_observed"),
        "missing state must not evaluate as state == 1"
    );
    assert!(
        !r_nostate
            .findings
            .iter()
            .any(|f| f.rule == "ap_health.device_reboot_observed"),
        "missing state with dropping uptime must never fire a High-confidence reboot finding: {:#?}",
        r_nostate.findings
    );
    assert!(
        r_nostate
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.device_reboot_observed"),
        "missing state rows must surface as Indeterminate"
    );
}

#[test]
fn wired_only_clients_are_excluded_from_wireless_sta_indeterminates() {
    let rs = Ruleset::embedded().unwrap();
    let wired_mac = "02:00:00:00:4e:2a";
    let unknown_mac = "02:00:00:00:99:01";
    let hybrid_mac = "02:00:00:00:99:02";

    // Snapshot 1: wired_mac (is_wired: true, no rx_rate/signal),
    // unknown_mac (is_wired absent, no rx_rate/signal),
    // hybrid_mac (is_wired: true, no rx_rate/signal).
    let mut s1 = Map::new();
    s1.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": wired_mac, "is_wired": true},
            {"mac": unknown_mac},
            {"mac": hybrid_mac, "is_wired": true}
        ]}),
    );
    // Snapshot 2: hybrid_mac switches to wireless (is_wired: false, still missing rx_rate/signal).
    let mut s2 = Map::new();
    s2.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": wired_mac, "is_wired": true},
            {"mac": unknown_mac},
            {"mac": hybrid_mac, "is_wired": false}
        ]}),
    );
    let inputs = [
        uniscope::series::SeriesInput {
            stamp: "s1",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &s1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "s2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &s2,
            fetches: &[],
        },
    ];
    let r = uniscope::check::run_rules_over_log(&inputs, &rs);

    // On a short log (< 8 clocked snapshots), `rule_client_rate` collapses to
    // ONE corpus-level Indeterminate counting only wireless/unclassified clients
    // (`unknown_mac` + `hybrid_mac` = 2, excluding `wired_mac`).
    let rate_indets: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == "throughput.client_rate_concentrated_low")
        .collect();
    assert_eq!(rate_indets.len(), 1, "{rate_indets:#?}");
    assert!(
        rate_indets[0].subject.is_none()
            && rate_indets[0]
                .reason
                .contains("2 wireless/unclassified subject(s) observed"),
        "wired-only client inflated short-log rate Indeterminate count: {rate_indets:#?}"
    );

    // Once the log reaches >= 8 clocked snapshots, per-client Indeterminates
    // name undersampled wireless/hybrid clients (`unknown_mac`, `hybrid_mac`)
    // and STILL exclude `wired_mac`.
    let active_wireless = "02:00:00:00:4e:04";
    let mut s_steady = Map::new();
    s_steady.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": wired_mac, "is_wired": true},
            {"mac": active_wireless, "is_wired": false, "rx_rate": 300_000.0}
        ]}),
    );
    let mut long_inputs = vec![inputs[0], inputs[1]];
    for step in 2..10u64 {
        long_inputs.push(uniscope::series::SeriesInput {
            stamp: "s_steady",
            integrity_hash: None,
            collected_at_ms: Some(NOW + step * HR),
            responses: &s_steady,
            fetches: &[],
        });
    }
    let r_long = uniscope::check::run_rules_over_log(&long_inputs, &rs);
    let long_rate_indets: Vec<_> = r_long
        .indeterminate
        .iter()
        .filter(|i| i.rule == "throughput.client_rate_concentrated_low")
        .collect();
    assert!(
        !long_rate_indets.iter().any(|i| matches!(
            &i.subject,
            Some(uniscope::check::Subject::Client { mac, .. }) if mac == wired_mac
        )),
        "wired-only client leaked into >=8-snapshot rate Indeterminate: {long_rate_indets:#?}"
    );
    for expected_mac in [unknown_mac, hybrid_mac] {
        assert!(
            long_rate_indets.iter().any(|i| matches!(
                &i.subject,
                Some(uniscope::check::Subject::Client { mac, .. }) if mac == expected_mac
            )),
            "client {expected_mac} should produce per-client Indeterminate at >=8 snapshots: {long_rate_indets:#?}"
        );
    }

    assert!(
        r_long
            .rules_evaluated
            .contains("throughput.client_rate_concentrated_low"),
        "8 usable rate samples must mark client_rate_concentrated_low evaluated"
    );

    // 8 clocked snapshots where the sole wireless client lacks `rx_rate` in
    // every row -> remains Indeterminate and MUST NOT mark `rules_evaluated`!
    let mut s_no_rate = Map::new();
    s_no_rate.insert(
        "stat_sta".to_string(),
        json!({"data": [{"mac": active_wireless, "is_wired": false}]}),
    );
    let no_rate_inputs: Vec<_> = (0..8u64)
        .map(|step| uniscope::series::SeriesInput {
            stamp: "s_norate",
            integrity_hash: None,
            collected_at_ms: Some(NOW + step * HR),
            responses: &s_no_rate,
            fetches: &[],
        })
        .collect();
    let r_no_rate = uniscope::check::run_rules_over_log(&no_rate_inputs, &rs);
    assert!(
        !r_no_rate
            .rules_evaluated
            .contains("throughput.client_rate_concentrated_low"),
        "8 valueless rows marked client_rate_concentrated_low evaluated: {:?}",
        r_no_rate.rules_evaluated
    );
    assert!(
        r_no_rate
            .indeterminate
            .iter()
            .any(|i| i.rule == "throughput.client_rate_concentrated_low"),
        "8 valueless rows produced no Indeterminate"
    );

    // In roaming rule, zero_usable count must be 2 (unknown + hybrid), NOT 3 (wired_mac excluded).
    let roam_ind = r
        .indeterminate
        .iter()
        .find(|i| i.rule == "roaming.client_alternate_ap_observed")
        .expect("expected roaming site refusal for unassessable wireless/unknown clients");
    assert!(
        roam_ind
            .reason
            .contains("2 client(s) had zero usable AP-attributed signal points"),
        "wired-only client inflated roaming zero_usable count: {}",
        roam_ind.reason
    );

    // Wired-only stat/sta snapshot (zero wireless clients): BOTH wireless rules must
    // emit site-level Indeterminate and NOT record themselves in rules_evaluated.
    let mut wired_only_snap = Map::new();
    wired_only_snap.insert(
        "stat_sta".to_string(),
        json!({"data": [
            {"mac": "02:00:00:00:4e:2a", "is_wired": true},
            {"mac": "02:00:00:00:4e:2b", "is_wired": true}
        ]}),
    );
    let r_wired_only = run_rules(&wired_only_snap, &rs, Some(NOW));
    for rule in [
        "throughput.client_rate_concentrated_low",
        "roaming.client_alternate_ap_observed",
    ] {
        assert!(
            !r_wired_only.rules_evaluated.contains(rule),
            "wired-only stat/sta must NOT mark {rule} evaluated: {:?}",
            r_wired_only.rules_evaluated
        );
        let ind = r_wired_only
            .indeterminate
            .iter()
            .find(|i| i.rule == rule)
            .unwrap_or_else(|| {
                panic!("wired-only stat/sta must emit site-level Indeterminate for {rule}")
            });
        assert!(
            ind.reason.contains("only wired clients"),
            "unexpected wired-only refusal for {rule}: {}",
            ind.reason
        );
    }
}

#[test]
fn width_not_in_effect_acceptance_mesh_confidence_and_controls() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Wired AP configured 40 MHz, operating 20 MHz -> Warn / High.
    let mut mismatch = Map::new();
    mismatch.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:01",
            "name": "wired-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 40}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}]
        }]}),
    );
    let r = run_rules(&mismatch, &rs, Some(NOW));
    assert!(r.rules_evaluated.contains("governance.width_not_in_effect"));
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "governance.width_not_in_effect")
        .expect("expected width_not_in_effect finding on 40 != 20");
    assert_eq!(f.sle, SleClass::Governance);
    assert_eq!(f.severity, Severity::Warn);
    assert_eq!(f.confidence, Confidence::High);
    assert!(f.summary.contains("40 MHz") && f.summary.contains("20 MHz"));
    assert!(f.summary.contains("OBSS") && f.summary.contains("DFS"));
    assert!(f.falsifier.contains("radio_table_stats[].bw"));

    // 2. Anti-acceptance: configured 40 MHz == operating 40 MHz -> silent, evaluated.
    let mut match_ok = Map::new();
    match_ok.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:02",
            "name": "ok-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 149, "ht": 40}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149, "bw": 40}]
        }]}),
    );
    let r_ok = run_rules(&match_ok, &rs, Some(NOW));
    assert!(
        r_ok.rules_evaluated
            .contains("governance.width_not_in_effect")
    );
    assert!(
        !r_ok
            .findings
            .iter()
            .any(|f| f.rule == "governance.width_not_in_effect"),
        "matching 40 == 40 width must be silent"
    );

    // 3. Wireless mesh child -> confidence drops to Medium, uplink.type in evidence.
    let mut mesh = Map::new();
    mesh.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:03",
            "name": "mesh-ap",
            "uplink": {"type": "wireless", "channel": 44},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": "auto", "ht": 80}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 40}]
        }]}),
    );
    let r_mesh = run_rules(&mesh, &rs, Some(NOW));
    let f_mesh = r_mesh
        .findings
        .iter()
        .find(|f| f.rule == "governance.width_not_in_effect")
        .expect("mesh width mismatch must still fire");
    assert_eq!(f_mesh.severity, Severity::Warn);
    assert_eq!(f_mesh.confidence, Confidence::Medium);
    assert!(
        f_mesh
            .evidence()
            .iter()
            .any(|e| e.name == "uplink.type" && e.value == "wireless")
    );

    // 4. Missing ht or bw -> per-radio Indeterminate, NOT in rules_evaluated.
    let mut missing = Map::new();
    missing.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:04",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}]
        }]}),
    );
    let r_missing = run_rules(&missing, &rs, Some(NOW));
    assert!(
        !r_missing
            .rules_evaluated
            .contains("governance.width_not_in_effect")
    );
    assert!(
        r_missing
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.width_not_in_effect" && i.reason.contains("ht"))
    );

    let mut missing_bw = Map::new();
    missing_bw.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:05",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 20}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6}]
        }]}),
    );
    let r_missing_bw = run_rules(&missing_bw, &rs, Some(NOW));
    assert!(
        !r_missing_bw
            .rules_evaluated
            .contains("governance.width_not_in_effect")
    );
    assert!(
        r_missing_bw
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.width_not_in_effect" && i.reason.contains("bw"))
    );

    // 5. bw == 0 (inactive/CAC sentinel) -> per-radio Indeterminate, NOT a finding.
    let mut zero_bw = Map::new();
    zero_bw.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:06",
            "name": "cac-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 100, "ht": 80}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 100, "bw": 0}]
        }]}),
    );
    let r_zero = run_rules(&zero_bw, &rs, Some(NOW));
    assert!(
        !r_zero
            .findings
            .iter()
            .any(|f| f.rule == "governance.width_not_in_effect"),
        "bw: 0 sentinel must NOT fire width_not_in_effect"
    );
    assert!(
        !r_zero
            .rules_evaluated
            .contains("governance.width_not_in_effect")
    );
    assert!(
        r_zero
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.width_not_in_effect" && i.reason.contains("zero"))
    );

    // 6. operating > configured (40 configured, 80 operating) omits narrowing-only OBSS/DFS/AFC text.
    let mut wider = Map::new();
    wider.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c1:07",
            "name": "wider-ap",
            "uplink": {"type": "wire"},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44, "ht": 40}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}]
        }]}),
    );
    let r_wider = run_rules(&wider, &rs, Some(NOW));
    let f_wider = r_wider
        .findings
        .iter()
        .find(|f| f.rule == "governance.width_not_in_effect")
        .expect("operating 80 MHz != configured 40 MHz must still fire");
    assert!(f_wider.summary.contains("40 MHz") && f_wider.summary.contains("80 MHz"));
    assert!(
        !f_wider.summary.contains("OBSS")
            && !f_wider.summary.contains("DFS")
            && !f_wider.summary.contains("AFC"),
        "operating > configured must not cite narrowing-only OBSS/DFS/AFC fallbacks: {}",
        f_wider.summary
    );
    assert!(
        !f_wider.falsifier.contains("OBSS") && !f_wider.falsifier.contains("DFS"),
        "operating > configured falsifier must not cite narrowing-only OBSS/DFS fallbacks: {}",
        f_wider.falsifier
    );
}

#[test]
fn min_rssi_active_fires_only_when_enabled_and_ignores_disabled_residue() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Enabled with threshold -> Info / High.
    let mut enabled = Map::new();
    enabled.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c2:01",
            "name": "ap-rssi",
            "radio_table": [{
                "name": "wifi1",
                "radio": "na",
                "channel": 44,
                "ht": 80,
                "min_rssi_enabled": true,
                "min_rssi": -70
            }],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}]
        }]}),
    );
    let r = run_rules(&enabled, &rs, Some(NOW));
    assert!(r.rules_evaluated.contains("governance.min_rssi_active"));
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "governance.min_rssi_active")
        .expect("expected min_rssi_active finding");
    assert_eq!(f.sle, SleClass::Governance);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.confidence, Confidence::High);
    assert!(f.summary.contains("-70 dBm"));
    assert!(f.summary.contains("uplink") && f.summary.contains("downlink"));
    assert!(f.falsifier.contains("min_rssi_enabled") && f.falsifier.contains("events/all.jsonl"));

    // 2. Anti-acceptance (config residue): min_rssi_enabled == false with min_rssi == -70 -> silent!
    let mut residue = Map::new();
    residue.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c2:02",
            "name": "ap-residue",
            "radio_table": [{
                "name": "wifi1",
                "radio": "na",
                "channel": 44,
                "ht": 80,
                "min_rssi_enabled": false,
                "min_rssi": -70
            }],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}]
        }]}),
    );
    let r_res = run_rules(&residue, &rs, Some(NOW));
    assert!(r_res.rules_evaluated.contains("governance.min_rssi_active"));
    assert!(
        !r_res
            .findings
            .iter()
            .any(|f| f.rule == "governance.min_rssi_active"),
        "dead min_rssi residue when min_rssi_enabled == false must NEVER fire"
    );

    // 3. min_rssi_enabled == true with min_rssi absent -> per-radio Indeterminate, no finding.
    let mut missing_dbm = Map::new();
    missing_dbm.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c2:03",
            "radio_table": [{
                "name": "wifi1",
                "radio": "na",
                "channel": 44,
                "ht": 80,
                "min_rssi_enabled": true
            }],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}]
        }]}),
    );
    let r_nodbm = run_rules(&missing_dbm, &rs, Some(NOW));
    assert!(
        !r_nodbm
            .findings
            .iter()
            .any(|f| f.rule == "governance.min_rssi_active")
    );
    assert!(
        r_nodbm
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.min_rssi_active" && i.reason.contains("min_rssi"))
    );
    assert!(
        !r_nodbm
            .rules_evaluated
            .contains("governance.min_rssi_active")
    );

    // 4. non-negative min_rssi (0 or positive legacy UniFi SNR-dB encoding)
    //    with min_rssi_enabled == true -> per-radio Indeterminate, NOT a dBm finding.
    for bad_rssi in [0, 20] {
        let mut pos_rssi = Map::new();
        pos_rssi.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:c2:04",
                "name": "legacy-snr-ap",
                "radio_table": [{
                    "name": "wifi1",
                    "radio": "na",
                    "channel": 44,
                    "ht": 80,
                    "min_rssi_enabled": true,
                    "min_rssi": bad_rssi
                }],
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}]
            }]}),
        );
        let r_pos = run_rules(&pos_rssi, &rs, Some(NOW));
        assert!(
            !r_pos
                .findings
                .iter()
                .any(|f| f.rule == "governance.min_rssi_active"),
            "non-negative min_rssi ({bad_rssi}) must NOT emit a dBm finding"
        );
        assert!(!r_pos.rules_evaluated.contains("governance.min_rssi_active"));
        assert!(
            r_pos.indeterminate.iter().any(|i| {
                i.rule == "governance.min_rssi_active"
                    && i.reason.contains("SNR-dB")
                    && i.reason.contains("refusing to mislabel units")
            }),
            "expected legacy SNR-dB Indeterminate reason for {bad_rssi}: {:#?}",
            r_pos.indeterminate
        );
    }
}

#[test]
fn band_2g_overlap_risk_acceptance_and_pigeonhole_anti_acceptance() {
    let rs = Ruleset::embedded().unwrap();

    // 1. 2.4 GHz at 40 MHz on channel 6 -> Info / High.
    let mut wide_2g = Map::new();
    wide_2g.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c3:01",
            "name": "wide-2g",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 40}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 40}]
        }]}),
    );
    let r_wide = run_rules(&wide_2g, &rs, Some(NOW));
    assert!(
        r_wide
            .rules_evaluated
            .contains("governance.band_2g_overlap_risk")
    );
    let f_wide = r_wide
        .findings
        .iter()
        .find(|f| f.rule == "governance.band_2g_overlap_risk")
        .expect("2.4 GHz 40 MHz must fire");
    assert_eq!(f_wide.sle, SleClass::Governance);
    assert_eq!(f_wide.severity, Severity::Info);
    assert_eq!(f_wide.confidence, Confidence::High);
    assert!(f_wide.summary.contains("40 MHz") && f_wide.summary.contains("1/5/9/13"));
    assert!(
        f_wide
            .summary
            .contains("two of the three non-overlapping 20 MHz channels")
            && f_wide
                .summary
                .contains("creates adjacent-channel overlap risk")
            && !f_wide.summary.contains("two-thirds"),
        "{}",
        f_wide.summary
    );
    assert!(f_wide.falsifier.contains("stat/device") && f_wide.falsifier.contains("stat/rogueap"));

    // 2. 2.4 GHz on channel 3 @ 20 MHz -> Info / High.
    let mut ch3 = Map::new();
    ch3.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c3:02",
            "name": "ch3-ap",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 3, "ht": 20}],
            "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 3, "bw": 20}]
        }]}),
    );
    let r_ch3 = run_rules(&ch3, &rs, Some(NOW));
    assert!(
        r_ch3
            .findings
            .iter()
            .any(|f| f.rule == "governance.band_2g_overlap_risk" && f.summary.contains("channel 3"))
    );

    // 3. Anti-acceptance: 4 APs on ch {1, 6, 11, 11} @ 20 MHz (pigeonhole sharing ch 11) -> silent!
    let mut clean_site = Map::new();
    clean_site.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:c3:11",
                "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 1, "ht": 20}],
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20}]
            },
            {
                "mac": "02:00:00:00:c3:12",
                "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 20}],
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}]
            },
            {
                "mac": "02:00:00:00:c3:13",
                "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 11, "ht": 20}],
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 11, "bw": 20}]
            },
            {
                "mac": "02:00:00:00:c3:14",
                "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 11, "ht": 20}],
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 11, "bw": 20}]
            }
        ]}),
    );
    let r_clean = run_rules(&clean_site, &rs, Some(NOW));
    assert!(
        r_clean
            .rules_evaluated
            .contains("governance.band_2g_overlap_risk")
    );
    assert!(
        !r_clean
            .findings
            .iter()
            .any(|f| f.rule == "governance.band_2g_overlap_risk"),
        "1/6/11 @ 20 MHz (including two APs sharing ch 11) must stay clean"
    );

    // 4. Anti-acceptance: 5 GHz ch 44 @ 80 MHz -> silent, not evaluated (no ng radio).
    let mut five_g = Map::new();
    five_g.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c3:20",
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44, "ht": 80}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 80}]
        }]}),
    );
    let r_5g = run_rules(&five_g, &rs, Some(NOW));
    assert!(
        !r_5g
            .findings
            .iter()
            .any(|f| f.rule == "governance.band_2g_overlap_risk")
    );
    assert!(
        !r_5g
            .rules_evaluated
            .contains("governance.band_2g_overlap_risk")
    );

    // 5. Missing operating stats on 2.4 GHz radio -> Indeterminate even if config has channel/ht.
    let mut no_stats = Map::new();
    no_stats.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:c3:30",
            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 3, "ht": 40}]
        }]}),
    );
    let r_nostats = run_rules(&no_stats, &rs, Some(NOW));
    assert!(
        !r_nostats
            .findings
            .iter()
            .any(|f| f.rule == "governance.band_2g_overlap_risk")
    );
    assert!(
        r_nostats
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.band_2g_overlap_risk")
    );
    assert!(
        !r_nostats
            .rules_evaluated
            .contains("governance.band_2g_overlap_risk")
    );

    // 6. zero sentinel on either channel or bw (or both) -> Indeterminate, NOT a finding.
    for (ch, bw) in [(0, 0), (0, 20), (6, 0)] {
        let mut zero_2g = Map::new();
        zero_2g.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:c3:31",
                "name": "inactive-2g",
                "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 6, "ht": 20}],
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": ch, "bw": bw}]
            }]}),
        );
        let r_zero_2g = run_rules(&zero_2g, &rs, Some(NOW));
        assert!(
            !r_zero_2g
                .findings
                .iter()
                .any(|f| f.rule == "governance.band_2g_overlap_risk"),
            "channel: {ch}, bw: {bw} sentinel must NOT fire band_2g_overlap_risk"
        );
        assert!(
            !r_zero_2g
                .rules_evaluated
                .contains("governance.band_2g_overlap_risk")
        );
        assert!(
            r_zero_2g
                .indeterminate
                .iter()
                .any(|i| i.rule == "governance.band_2g_overlap_risk" && i.reason.contains("zero"))
        );
    }
}

#[test]
fn airtime_not_self_sustained_acceptance_decomposition_i6a_and_threshold_overlay() {
    let rs = Ruleset::embedded().unwrap();

    // Helper: build N clocked snapshots with two APs on the same 2.4 GHz channel 11
    // (one wired parent/sibling, one wireless mesh sibling) so own-site co-channel
    // decomposition and structural mesh note are both exercised.
    let make_log = |samples: &[(f64, f64, f64)], sib_self: Option<(f64, f64)>| {
        samples
            .iter()
            .map(|&(tot, rx, tx)| {
                let mut sib_stats = json!({
                    "name": "wifi0", "radio": "ng", "channel": 11, "bw": 20, "cu_total": 30
                });
                if let Some((srx, stx)) = sib_self {
                    sib_stats["cu_self_rx"] = json!(srx);
                    sib_stats["cu_self_tx"] = json!(stx);
                }
                let mut m = Map::new();
                m.insert(
                    "stat_device".to_string(),
                    json!({"data": [
                        {
                            "mac": "02:00:00:00:c4:01",
                            "name": "ap-main",
                            "uplink": {"type": "wire"},
                            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 11, "ht": 20}],
                            "radio_table_stats": [{
                                "name": "wifi0", "radio": "ng", "channel": 11, "bw": 20,
                                "cu_total": tot, "cu_self_rx": rx, "cu_self_tx": tx
                            }]
                        },
                        {
                            "mac": "02:00:00:00:c4:02",
                            "name": "ap-mesh",
                            "uplink": {"type": "wireless", "channel": 11},
                            "radio_table": [{"name": "wifi0", "radio": "ng", "channel": 11, "ht": 20}],
                            "radio_table_stats": [sib_stats]
                        }
                    ]}),
                );
                m
            })
            .collect::<Vec<_>>()
    };

    let run_log = |log: &[Map<String, Value>], ruleset: &Ruleset| {
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "s",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        uniscope::check::run_rules_over_log(&inputs, ruleset)
    };

    // 1. Exact boundary: 6 samples where airtime_not_self == 40.0 (50 - 6 - 4 == 40.0).
    //    Sibling AP on same band+channel has cu_self = 10 + 5 = 15%, unattributed = 25%.
    let boundary_log = make_log(&[(50.0, 6.0, 4.0); 6], Some((10.0, 5.0)));
    let r = run_log(&boundary_log, &rs);
    assert!(
        r.rules_evaluated
            .contains("capacity.airtime_not_self_sustained")
    );
    let f = r
        .findings
        .iter()
        .find(|f| {
            f.rule == "capacity.airtime_not_self_sustained"
                && matches!(
                    &f.subject,
                    uniscope::check::Subject::Radio { device_mac, .. } if device_mac == "02:00:00:00:c4:01"
                )
        })
        .expect("exact boundary median == 40.0 must fire");
    assert_eq!(f.sle, SleClass::Capacity);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.confidence, Confidence::Low);
    assert!(f.summary.contains("40.0%"));
    assert!(
        f.summary.contains("channel 11 @ 20 MHz"),
        "summary must include operating channel + width vantage: {}",
        f.summary
    );
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name.contains("operating vantage") && e.value == "channel 11 @ 20 MHz"),
        "evidence must include operating channel + width vantage: {:#?}",
        f.evidence()
    );
    assert!(f.summary.contains("Window::Unknown"));
    assert!(f.summary.contains("-82 dBm") && f.summary.contains("-62 dBm"));
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name.contains("raw medians") && e.value.contains("50.0% / 6.0% / 4.0%")),
        "raw cu_* medians must ride as evidence (I6): {:#?}",
        f.evidence()
    );
    let coch_ev = f
        .evidence()
        .iter()
        .find(|e| e.name.contains("co-channel decomposition"))
        .expect("own-site co-channel decomposition must be present");
    assert!(
        coch_ev.value.contains("15.0%")
            && coch_ev.value.contains("25.0%")
            && coch_ev.value.contains("upper bound")
            && coch_ev.value.contains("lower bound")
            && coch_ev.value.contains("structural")
            && coch_ev.value.contains("double-counts mesh backhaul"),
        "expected upper/lower bound framing and mesh double-counting warning: {}",
        coch_ev.value
    );
    assert!(
        f.evidence().iter().any(
            |e| e.name.contains("independence") && e.value.contains("arithmetically dependent")
        )
    );

    // 2. Threshold overlay: raising thresholds.airtime_not_self_pct to 45.0 suppresses the 40.0% finding.
    let dir = common::unique_scratch("airtime-thresh");
    let cfg = dir.join("high.toml");
    fs::write(&cfg, "[thresholds]\nairtime_not_self_pct = 45.0\n").unwrap();
    let rs_high = Ruleset::load(Some(&cfg)).unwrap();
    let r_suppressed = run_log(&boundary_log, &rs_high);
    assert!(
        !r_suppressed
            .findings
            .iter()
            .any(|f| f.rule == "capacity.airtime_not_self_sustained"),
        "raising thresholds.airtime_not_self_pct above median must suppress the finding"
    );
    fs::remove_dir_all(&dir).ok();

    // 3. Fewer than 6 clocked snapshots -> site-level Indeterminate, NOT in rules_evaluated.
    let short_log = make_log(&[(60.0, 5.0, 5.0); 5], Some((10.0, 5.0)));
    let r_short = run_log(&short_log, &rs);
    assert!(
        !r_short
            .rules_evaluated
            .contains("capacity.airtime_not_self_sustained")
    );
    assert!(
        r_short
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.airtime_not_self_sustained"
                && i.subject.is_none()
                && i.reason.contains("5 available"))
    );

    // 4. I6a negative residual exclusion: 5 valid + 2 negative residuals (10 - 8 - 5 = -3)
    //    must NOT clamp negatives to 0; radio drops to 5 usable < 6 -> per-radio Indeterminate
    //    explicitly counting the 2 negative-residual exclusions.
    let neg_log = make_log(
        &[
            (60.0, 5.0, 5.0),
            (60.0, 5.0, 5.0),
            (60.0, 5.0, 5.0),
            (60.0, 5.0, 5.0),
            (60.0, 5.0, 5.0),
            (10.0, 8.0, 5.0),
            (10.0, 8.0, 5.0),
        ],
        Some((10.0, 5.0)),
    );
    let r_neg = run_log(&neg_log, &rs);
    let ind_neg = r_neg
        .indeterminate
        .iter()
        .find(|i| {
            i.rule == "capacity.airtime_not_self_sustained"
                && matches!(
                    &i.subject,
                    Some(uniscope::check::Subject::Radio { device_mac, .. }) if device_mac == "02:00:00:00:c4:01"
                )
        })
        .expect("radio with 5 usable + 2 negative I6a residuals must be Indeterminate");
    assert!(
        ind_neg.reason.contains("5 of 6") && ind_neg.reason.contains("2 excluded for negative"),
        "expected I6a exclusion count in Indeterminate reason: {}",
        ind_neg.reason
    );

    // 5. Missing sibling cu_self_* must NEVER be coalesced to 0 in own-site decomposition.
    let missing_sib_log = make_log(&[(60.0, 5.0, 5.0); 6], None);
    let r_miss_sib = run_log(&missing_sib_log, &rs);
    let f_miss_sib = r_miss_sib
        .findings
        .iter()
        .find(|f| {
            f.rule == "capacity.airtime_not_self_sustained"
                && matches!(
                    &f.subject,
                    uniscope::check::Subject::Radio { device_mac, .. } if device_mac == "02:00:00:00:c4:01"
                )
        })
        .expect("finding must still fire when sibling cu_self_* is absent");
    let coch_miss = f_miss_sib
        .evidence()
        .iter()
        .find(|e| e.name.contains("co-channel decomposition"))
        .unwrap();
    assert!(
        coch_miss.value.contains("unavailable") && coch_miss.value.contains("never coalesced to 0"),
        "missing sibling cu_self_* must not be coalesced to 0: {}",
        coch_miss.value
    );

    // 6. negative-residual branch (own > not_self -> neg_unattrib > 0): must STILL use
    //    upper/lower bound framing and warn about wireless-mesh double-counting.
    let neg_unattrib_log = make_log(&[(50.0, 6.0, 4.0); 6], Some((30.0, 20.0)));
    let r_neg_unattrib = run_log(&neg_unattrib_log, &rs);
    let f_neg_unattrib = r_neg_unattrib
        .findings
        .iter()
        .find(|f| {
            f.rule == "capacity.airtime_not_self_sustained"
                && matches!(
                    &f.subject,
                    uniscope::check::Subject::Radio { device_mac, .. } if device_mac == "02:00:00:00:c4:01"
                )
        })
        .expect("finding must fire when own-site sibling sum exceeds not_self");
    let coch_neg = f_neg_unattrib
        .evidence()
        .iter()
        .find(|e| e.name.contains("co-channel decomposition"))
        .unwrap();
    assert!(
        coch_neg.value.contains("upper bound")
            && coch_neg.value.contains("lower-bound")
            && coch_neg.value.contains("went negative in 6 of 6")
            && coch_neg.value.contains("double-counts mesh backhaul"),
        "negative-residual sibling branch must keep upper/lower bound & mesh warning: {}",
        coch_neg.value
    );

    // 7. 0 own-site siblings on the same primary channel must NEVER assert "full median is
    //    unattributed to own-site APs", and must qualify bonded/adjacent channels.
    let solo_log: Vec<Map<String, Value>> = (0..6)
        .map(|_| {
            let mut m = Map::new();
            m.insert(
                "stat_device".to_string(),
                json!({"data": [{
                    "mac": "02:00:00:00:c4:10",
                    "name": "solo-ap",
                    "uplink": {"type": "wire"},
                    "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "ht": 80}],
                    "radio_table_stats": [{
                        "name": "wifi1", "radio": "na", "channel": 36, "bw": 80,
                        "cu_total": 55, "cu_self_rx": 5, "cu_self_tx": 5
                    }]
                }]}),
            );
            m
        })
        .collect();
    let r_solo = run_log(&solo_log, &rs);
    let f_solo = r_solo
        .findings
        .iter()
        .find(|f| f.rule == "capacity.airtime_not_self_sustained")
        .expect("solo AP with 45% median not_self must fire");
    assert!(f_solo.summary.contains("channel 36 @ 80 MHz"));
    let coch_solo = f_solo
        .evidence()
        .iter()
        .find(|e| e.name.contains("co-channel decomposition"))
        .unwrap();
    assert!(
        coch_solo
            .value
            .contains("0 own-site siblings on the same primary channel")
            && coch_solo
                .value
                .contains("bonded 40/80/160/320 MHz or adjacent-channel siblings")
            && !coch_solo.value.contains("full median"),
        "zero primary-channel sibling text must qualify bonded/adjacent channels: {}",
        coch_solo.value
    );

    // 8. moving channel mid-history (4 samples on ch 11 at 60% + 4 samples on ch 1 at 10%)
    //    must NOT pool two different RF channels into 8 samples -> each (ch, bw) has 4 < 6 ->
    //    per-vantage Indeterminate, zero findings!
    let moved_log: Vec<Map<String, Value>> = (0..8)
        .map(|i| {
            let (ch, tot) = if i < 4 { (11, 65.0) } else { (1, 15.0) };
            let mut m = Map::new();
            m.insert(
                "stat_device".to_string(),
                json!({"data": [{
                    "mac": "02:00:00:00:c4:20",
                    "name": "moved-ap",
                    "uplink": {"type": "wire"},
                    "radio_table": [{"name": "wifi0", "radio": "ng", "channel": ch, "ht": 20}],
                    "radio_table_stats": [{
                        "name": "wifi0", "radio": "ng", "channel": ch, "bw": 20,
                        "cu_total": tot, "cu_self_rx": 3, "cu_self_tx": 2
                    }]
                }]}),
            );
            m
        })
        .collect();
    let r_moved = run_log(&moved_log, &rs);
    assert!(
        !r_moved
            .findings
            .iter()
            .any(|f| f.rule == "capacity.airtime_not_self_sustained"),
        "4 samples on ch 11 + 4 samples on ch 1 must NOT pool into 8 samples: {:#?}",
        r_moved.findings
    );
    assert!(
        !r_moved
            .rules_evaluated
            .contains("capacity.airtime_not_self_sustained")
    );
    let moved_indets: Vec<_> = r_moved
        .indeterminate
        .iter()
        .filter(|i| i.rule == "capacity.airtime_not_self_sustained")
        .collect();
    assert_eq!(
        moved_indets.len(),
        2,
        "expected separate Indeterminate entries for ch 1 and ch 11 partitions: {moved_indets:#?}"
    );
    assert!(
        moved_indets
            .iter()
            .any(|i| i.reason.contains("channel 11 @ 20 MHz") && i.reason.contains("4 of 6"))
            && moved_indets
                .iter()
                .any(|i| i.reason.contains("channel 1 @ 20 MHz") && i.reason.contains("4 of 6")),
        "expected each partition's channel/width vantage in Indeterminate reason: {moved_indets:#?}"
    );
}

/// One AP whose `vap_table` holds the given rows, per snapshot: (collection
/// instant, snapshot stamp, rows).
fn run_vap_snapshots(snapshots: &[(u64, String, Vec<Value>)]) -> uniscope::check::CheckReport {
    let rs = Ruleset::embedded().unwrap();
    let log: Vec<Map<String, Value>> = snapshots
        .iter()
        .map(|(_, _, rows)| {
            let mut m = Map::new();
            m.insert(
                "stat_device".to_string(),
                json!({"data": [{
                    "mac": "02:00:00:00:04:c1", "name": "ap-lab", "vap_table": rows
                }]}),
            );
            m
        })
        .collect();
    let inputs: Vec<_> = log
        .iter()
        .zip(snapshots)
        .map(|(r, (at_ms, stamp, _))| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*at_ms),
            responses: r,
            fetches: &[],
        })
        .collect();
    uniscope::check::run_rules_over_log(&inputs, &rs)
}

fn vap_row(bssid: &str, reasons: Value) -> Value {
    json!({
        "bssid": bssid, "essid": "ssid-2", "radio_name": "wifi1", "radio": "na",
        "num_sta": 4, "reasons_bar_chart": reasons
    })
}

/// One AP, one VAP per snapshot, at the instants given.
fn run_vap_log(observations: &[(u64, Value)]) -> uniscope::check::CheckReport {
    let snapshots: Vec<_> = observations
        .iter()
        .map(|(at_ms, chart)| {
            (
                *at_ms,
                "v".to_string(),
                vec![vap_row("02:00:00:00:04:c2", chart.clone())],
            )
        })
        .collect();
    run_vap_snapshots(&snapshots)
}

const VAP_RULE: &str = "ap_health.vap_anomalies_persistent";

#[test]
fn a_vap_counter_with_no_value_is_not_counted_as_zero() {
    let hourly = |charts: Vec<Value>| -> Vec<(u64, Value)> {
        charts
            .into_iter()
            .enumerate()
            .map(|(i, c)| (NOW + i as u64 * HR, c))
            .collect()
    };
    let summary = |r: &uniscope::check::CheckReport| {
        r.findings
            .iter()
            .find(|f| f.rule == VAP_RULE)
            .map(|f| f.summary.clone())
    };

    // Non-zero in all six observations that carry a value; no value in four
    // more. Six of six is persistent. Reading the four as zeros makes it six
    // of ten, and the counter disappears from the report.
    for missing in [
        json!({"signal": 0}),
        json!({"wifi_retries": null, "signal": 0}),
    ] {
        let mut charts = vec![json!({"wifi_retries": 3, "signal": 0}); 6];
        charts.extend(vec![missing.clone(); 4]);
        let r = run_vap_log(&hourly(charts));
        let text = summary(&r).unwrap_or_else(|| panic!("no finding for {missing}"));
        assert!(
            text.contains(
                "reasons_bar_chart.wifi_retries (6/6, max=3; no value in 4 other observation(s))"
            ),
            "{text}"
        );
    }

    // Control: the same ten observations with a measured zero in those four
    // are six of ten, and that is not persistent.
    let mut charts = vec![json!({"wifi_retries": 3, "signal": 0}); 6];
    charts.extend(vec![json!({"wifi_retries": 0, "signal": 0}); 4]);
    let r = run_vap_log(&hourly(charts));
    assert_eq!(summary(&r), None);
    assert!(r.rules_evaluated.contains(VAP_RULE));

    // A counter that is non-zero but has a value in too few observations is
    // neither persistent nor clean, and says so.
    let mut charts = vec![json!({"wifi_retries": 3, "signal": 0}); 5];
    charts.extend(vec![json!({"signal": 0}); 5]);
    let r = run_vap_log(&hourly(charts));
    assert_eq!(summary(&r), None);
    let notes: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == VAP_RULE)
        .map(|i| i.reason.as_str())
        .collect();
    assert!(
        notes
            .iter()
            .any(|n| n.contains("reasons_bar_chart.wifi_retries (5 of 10)")),
        "{notes:#?}"
    );
    // Control: a counter with a value throughout leaves no such note. (The
    // fixture carries no anomalies chart, which is noted separately.)
    let r = run_vap_log(&hourly(vec![json!({"wifi_retries": 0, "signal": 0}); 10]));
    assert!(
        !r.indeterminate
            .iter()
            .any(|i| i.rule == VAP_RULE && i.reason.contains("had a value in fewer than")),
        "{:#?}",
        r.indeterminate
    );
}

#[test]
fn vap_observations_sharing_an_instant_are_one_observation_or_none() {
    let chart = |retries: u64| json!({"wifi_retries": retries, "signal": 0});
    let of_rule = |r: &uniscope::check::CheckReport| {
        (
            r.findings
                .iter()
                .filter(|f| f.rule == VAP_RULE)
                .map(|f| f.summary.clone())
                .collect::<Vec<_>>(),
            r.indeterminate
                .iter()
                .filter(|i| i.rule == VAP_RULE)
                .map(|i| i.reason.clone())
                .collect::<Vec<_>>(),
        )
    };

    // Six snapshots at three instants are three observations, not six.
    let doubled: Vec<(u64, Value)> = (0..6).map(|i| (NOW + (i / 2) * HR, chart(3))).collect();
    let r = run_vap_log(&doubled);
    let (findings, notes) = of_rule(&r);
    assert!(findings.is_empty(), "{findings:#?}");
    assert!(!r.rules_evaluated.contains(VAP_RULE));
    assert!(
        notes.iter().any(|n| n.contains("3 available")),
        "{notes:#?}"
    );

    // Control: the same six snapshots an hour apart are six observations.
    let spread: Vec<(u64, Value)> = (0..6).map(|i| (NOW + i * HR, chart(3))).collect();
    let (findings, notes) = of_rule(&run_vap_log(&spread));
    assert_eq!(findings.len(), 1, "{notes:#?}");
    assert!(findings[0].contains("(6/6, max=3)"), "{findings:#?}");

    // Agreeing copies at one instant collapse into one: seven snapshots at six
    // instants are six observations.
    let mut with_copy = spread.clone();
    with_copy.push((NOW, chart(3)));
    let (findings, notes) = of_rule(&run_vap_log(&with_copy));
    assert_eq!(findings.len(), 1, "{notes:#?}");
    assert!(findings[0].contains("(6/6, max=3)"), "{findings:#?}");
    assert!(
        !notes.iter().any(|n| n.contains("collection instant(s)")),
        "{notes:#?}"
    );

    // Two snapshots at one instant that disagree have no order, so neither
    // is used: that leaves five instants, which is too few, and the report
    // says an instant was dropped.
    let mut conflicting = spread;
    conflicting.push((NOW, chart(9)));
    let (findings, notes) = of_rule(&run_vap_log(&conflicting));
    assert!(findings.is_empty(), "{findings:#?}");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("reasons_obs=5") && n.contains("1 collection instant(s)")),
        "{notes:#?}"
    );
}

#[test]
fn a_vap_whose_counters_were_never_assessed_is_not_reported_as_checked_and_quiet() {
    let notes = |r: &uniscope::check::CheckReport| -> Vec<String> {
        r.indeterminate
            .iter()
            .filter(|i| i.rule == VAP_RULE && i.reason.contains("had a value in fewer than"))
            .map(|i| i.reason.clone())
            .collect()
    };
    // Six observations, a different counter in each, every one zero. The
    // chart was observed six times and no counter in it more than once.
    let scattered: Vec<(u64, Value)> = (0..6u64)
        .map(|i| {
            let mut chart = Map::new();
            chart.insert(format!("counter_{i}"), json!(0));
            (NOW + i * HR, Value::Object(chart))
        })
        .collect();
    let r = run_vap_log(&scattered);
    assert!(!r.findings.iter().any(|f| f.rule == VAP_RULE));
    let notes_scattered = notes(&r);
    assert_eq!(notes_scattered.len(), 1, "{:#?}", r.indeterminate);
    assert!(
        notes_scattered[0].contains(
            "no counter in reasons_bar_chart had a value in 6 of its 6 observations (6 \
             counter(s) seen)"
        ),
        "{notes_scattered:#?}"
    );

    // Control: one counter, zero in all six, was assessed and is quiet.
    let steady: Vec<(u64, Value)> = (0..6u64)
        .map(|i| (NOW + i * HR, json!({"counter_0": 0})))
        .collect();
    assert_eq!(notes(&run_vap_log(&steady)), Vec::<String>::new());
}

#[test]
fn rows_for_one_vap_inside_one_snapshot_must_agree_to_count() {
    let bssid = "02:00:00:00:04:c2";
    let hourly = |rows: Vec<Value>| -> Vec<(u64, String, Vec<Value>)> {
        (0..6u64)
            .map(|i| (NOW + i * HR, format!("s{i}"), rows.clone()))
            .collect()
    };
    let outcome = |r: &uniscope::check::CheckReport| {
        (
            r.findings.iter().filter(|f| f.rule == VAP_RULE).count(),
            r.indeterminate
                .iter()
                .filter(|i| i.rule == VAP_RULE && i.reason.contains("collection instant(s)"))
                .count(),
        )
    };
    let nonzero = vap_row(bssid, json!({"wifi_retries": 1}));
    let zero = vap_row(bssid, json!({"wifi_retries": 0}));

    // The same VAP twice in every snapshot, disagreeing. Whichever row comes
    // first, there is no observation to count.
    for rows in [
        vec![nonzero.clone(), zero.clone()],
        vec![zero.clone(), nonzero.clone()],
    ] {
        let r = run_vap_snapshots(&hourly(rows));
        assert_eq!(outcome(&r), (0, 1), "{:#?}", r.indeterminate);
    }
    // Controls: two agreeing rows are one observation; one row is one too.
    for rows in [
        vec![nonzero.clone(), nonzero.clone()],
        vec![nonzero.clone()],
    ] {
        let r = run_vap_snapshots(&hourly(rows));
        assert_eq!(outcome(&r), (1, 0), "{:#?}", r.indeterminate);
    }
}

#[test]
fn duplicate_vap_rows_conflict_only_over_what_this_rule_reads() {
    let bssid = "02:00:00:00:04:c2";
    let hourly = |rows: Vec<Value>| -> Vec<(u64, String, Vec<Value>)> {
        (0..6u64)
            .map(|i| (NOW + i * HR, format!("s{i}"), rows.clone()))
            .collect()
    };
    let outcome = |r: &uniscope::check::CheckReport| {
        (
            r.findings.iter().filter(|f| f.rule == VAP_RULE).count(),
            r.indeterminate
                .iter()
                .filter(|i| i.rule == VAP_RULE && i.reason.contains("collection instant(s)"))
                .map(|i| i.reason.clone())
                .collect::<Vec<_>>(),
        )
    };
    let with = |field: &str, value: Value| {
        let mut row = vap_row(bssid, json!({"wifi_retries": 1}));
        row[field] = value;
        row
    };

    // Two rows for one VAP whose charts and station count agree. They differ
    // in a latency reading this rule never looks at: one observation.
    let r = run_vap_snapshots(&hourly(vec![
        with("dns_avg_latency", json!(1)),
        with("dns_avg_latency", json!(2)),
    ]));
    assert_eq!(outcome(&r), (1, Vec::new()), "{:#?}", r.indeterminate);

    // Control: differing in the station count, which decides whether the
    // anomalies chart is a placeholder, is a real conflict, and the note
    // says rows disagreed without blaming separate snapshots.
    let r = run_vap_snapshots(&hourly(vec![
        with("num_sta", json!(4)),
        with("num_sta", json!(0)),
    ]));
    let (findings, notes) = outcome(&r);
    assert_eq!((findings, notes.len()), (0, 1), "{notes:#?}");
    assert!(
        notes[0].contains("rows sharing the instant disagreed"),
        "{notes:#?}"
    );
}

#[test]
fn a_counter_that_came_and_went_is_not_a_standing_note_beside_assessed_ones() {
    let note = |r: &uniscope::check::CheckReport| -> Vec<String> {
        r.indeterminate
            .iter()
            .filter(|i| i.rule == VAP_RULE && i.reason.contains("had a value in fewer than"))
            .map(|i| i.reason.clone())
            .collect()
    };
    let observations = |stray: Value| -> Vec<(u64, Value)> {
        (0..8u64)
            .map(|i| {
                let mut chart = json!({"wifi_retries": 0, "signal": 0});
                if i == 0 {
                    chart["short_lived"] = stray.clone();
                }
                (NOW + i * HR, chart)
            })
            .collect()
    };

    // Two counters assessed over eight observations; a third appeared once,
    // as zero, and never again. Nothing about it was non-zero, and the chart
    // was assessed: no note.
    assert_eq!(
        note(&run_vap_log(&observations(json!(0)))),
        Vec::<String>::new()
    );

    // Control: the same stray counter non-zero is named, every time.
    let notes = note(&run_vap_log(&observations(json!(3))));
    assert_eq!(notes.len(), 1, "{notes:#?}");
    assert!(
        notes[0].contains("reasons_bar_chart.short_lived (1 of 8)"),
        "{notes:#?}"
    );
    assert!(!notes[0].contains("zero whenever"), "{notes:#?}");
}

#[test]
fn a_vap_finding_cites_the_snapshots_that_held_that_vap() {
    // Two snapshots at each instant: `a*` holds one VAP, `b*` the other.
    let (quiet, noisy) = ("02:00:00:00:04:d1", "02:00:00:00:04:d2");
    let mut snapshots = Vec::new();
    for i in 0..6u64 {
        snapshots.push((
            NOW + i * HR,
            format!("a{i}"),
            vec![vap_row(quiet, json!({"wifi_retries": 0}))],
        ));
        snapshots.push((
            NOW + i * HR,
            format!("b{i}"),
            vec![vap_row(noisy, json!({"wifi_retries": 2}))],
        ));
    }
    let r = run_vap_snapshots(&snapshots);
    let findings: Vec<_> = r.findings.iter().filter(|f| f.rule == VAP_RULE).collect();
    assert_eq!(findings.len(), 1);
    let span = findings[0]
        .evidence()
        .iter()
        .find(|e| e.name == "window span")
        .expect("window span evidence")
        .value
        .clone();
    assert!(span.contains("b0 -> b5"), "{span}");
    assert!(!span.contains("a0"), "{span}");
}

#[test]
fn vap_anomalies_persistent_acceptance_sentinel_exclusion_and_controls() {
    let rs = Ruleset::embedded().unwrap();
    let run_vaps = |vaps_per_snap: Vec<Value>| {
        let log: Vec<Map<String, Value>> = vaps_per_snap
            .into_iter()
            .map(|vap| {
                let mut m = Map::new();
                m.insert(
                    "stat_device".to_string(),
                    json!({"data": [{
                        "mac": "02:00:00:00:04:a2",
                        "name": "ap-lab",
                        "model": "APPRO6",
                        "vap_table": [vap]
                    }]}),
                );
                m
            })
            .collect();
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "v",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        uniscope::check::run_rules_over_log(&inputs, &rs)
    };

    // 1a. Persistent `reasons_bar_chart.wifi_retries > 0` in 5 of 6 samples (>= 80%: 5*5 >= 6*4)
    //     fires Info / Low / ApHealth with exact counts, Window::Unknown, and I7 caveat.
    let five_of_six: Vec<Value> = [3u64, 1, 0, 2, 4, 1]
        .into_iter()
        .map(|retries| {
            json!({
                "essid": "ssid-2",
                "radio_name": "wifi1",
                "radio": "na",
                "num_sta": 4,
                "reasons_bar_chart": {"wifi_retries": retries, "phy_rate": 0},
                "anomalies_bar_chart": {"high_wifi_retries": 0}
            })
        })
        .collect();
    let r5 = run_vaps(five_of_six);
    assert!(
        r5.rules_evaluated
            .contains("ap_health.vap_anomalies_persistent")
    );
    let vap_findings: Vec<_> = r5
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.vap_anomalies_persistent")
        .collect();
    assert_eq!(vap_findings.len(), 1, "at most one finding per VAP");
    let f = vap_findings[0];
    assert_eq!(f.sle, SleClass::ApHealth);
    assert_eq!(f.severity, Severity::Info);
    assert_eq!(f.confidence, Confidence::Low);
    assert!(
        f.summary
            .contains("reasons_bar_chart.wifi_retries (5/6, max=4)"),
        "summary should list exact (nonzero/n, max_count): {}",
        f.summary
    );
    assert!(
        f.summary.contains("Window::Unknown"),
        "summary must carry Window::Unknown caveat: {}",
        f.summary
    );
    assert!(
        f.summary.contains("RF keys overlap")
            && f.summary.contains("capacity.ap_retry_share")
            && f.summary.contains("coverage.client_signal_sustained")
            && f.summary
                .contains("throughput.client_rate_concentrated_low"),
        "summary must name the rules this one is not independent of (I7): {}",
        f.summary
    );
    assert!(!f.falsifier.is_empty());

    // 1b. Exact boundary control: 4 of 6 (< 80%: 4*5 = 20 < 24) stays silent while evaluated.
    let four_of_six: Vec<Value> = [3u64, 1, 0, 2, 0, 1]
        .into_iter()
        .map(|retries| {
            json!({
                "essid": "ssid-2",
                "radio_name": "wifi1",
                "radio": "na",
                "num_sta": 4,
                "reasons_bar_chart": {"wifi_retries": retries},
                "anomalies_bar_chart": {"high_wifi_retries": 0}
            })
        })
        .collect();
    let r4 = run_vaps(four_of_six);
    assert!(
        r4.rules_evaluated
            .contains("ap_health.vap_anomalies_persistent")
    );
    assert!(
        !r4.findings
            .iter()
            .any(|f| f.rule == "ap_health.vap_anomalies_persistent"),
        "4/6 (< 80%) must stay silent: {:#?}",
        r4.findings
    );

    // 2. Empty-VAP all-1s sentinel (`num_sta: 0` + all 16 `anomalies_bar_chart` keys == 1
    //    across 6 snapshots, `reasons_bar_chart` all 0) must NOT fire on `anomalies_bar_chart`.
    let sentinel_snaps: Vec<Value> = (0..6)
        .map(|_| {
            json!({
                "essid": "ssid-2",
                "radio_name": "wifi1",
                "radio": "na",
                "num_sta": 0,
                "reasons_bar_chart": {
                    "wifi_retries": 0,
                    "signal": 0,
                    "phy_rate": 0
                },
                "anomalies_bar_chart": {
                    "high_disconnect_count": 1,
                    "high_dns_latency": 1,
                    "high_icmp_rtt": 1,
                    "high_tcp_latency": 1,
                    "high_tcp_packet_loss": 1,
                    "high_wifi_drops": 1,
                    "high_wifi_latency": 1,
                    "high_wifi_retries": 1,
                    "low_phy_rate": 1,
                    "no_dhcp_response": 1,
                    "poor_stream_eff": 1,
                    "sleepy_client": 1,
                    "sta_arp_timeout": 1,
                    "sta_dns_timeout": 1,
                    "sta_ip_timeout": 1,
                    "weak_signal": 1
                }
            })
        })
        .collect();
    let r_sentinel = run_vaps(sentinel_snaps);
    assert!(
        r_sentinel
            .rules_evaluated
            .contains("ap_health.vap_anomalies_persistent"),
        "reasons_bar_chart was usable across 6 snapshots so rule is evaluated"
    );
    assert!(
        !r_sentinel
            .findings
            .iter()
            .any(|f| f.rule == "ap_health.vap_anomalies_persistent"),
        "empty-VAP all-1s sentinel must NOT fire on anomalies_bar_chart: {:#?}",
        r_sentinel.findings
    );
    assert!(
        r_sentinel.indeterminate.iter().any(|ind| {
            ind.rule == "ap_health.vap_anomalies_persistent"
                && ind.subject.is_some()
                && ind.reason.contains("anomalies_obs=0")
                && ind.reason.contains("sentinel_excluded=6")
        }),
        "sentinel-suppressed anomalies_bar_chart must emit explicit per-VAP Indeterminate: {:#?}",
        r_sentinel.indeterminate
    );

    // 3. < 6 clocked snapshots emits Indeterminate and does NOT mark rules_evaluated.
    let five_snaps: Vec<Value> = (0..5)
        .map(|_| {
            json!({
                "essid": "ssid-2",
                "radio_name": "wifi1",
                "radio": "na",
                "num_sta": 4,
                "reasons_bar_chart": {"wifi_retries": 5}
            })
        })
        .collect();
    let r_short = run_vaps(five_snaps);
    assert!(
        !r_short
            .rules_evaluated
            .contains("ap_health.vap_anomalies_persistent")
    );
    assert!(
        r_short
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.vap_anomalies_persistent" && i.subject.is_none()),
        "fewer than 6 clocked snapshots must emit site-level Indeterminate: {:#?}",
        r_short.indeterminate
    );

    // 4. mixed-chart independence: 10 snapshots where 3 have `num_sta: 0` + all-1s
    //    `anomalies_bar_chart` sentinel (with populated `reasons_bar_chart` all 0) and 7 have
    //    `num_sta: 5` + `anomalies_bar_chart.high_wifi_retries: 2` -> `anomalies_bar_chart`
    //    persistence is 7/7 (100% >= 80%) and MUST fire (a shared denominator of 10 would have
    //    computed 7/10 = 70% and silently missed it).
    let mut mixed_snaps: Vec<Value> = Vec::new();
    for _ in 0..3 {
        mixed_snaps.push(json!({
            "bssid": "02:00:00:00:04:b1",
            "essid": "ssid-2",
            "radio_name": "wifi1",
            "radio": "na",
            "num_sta": 0,
            "reasons_bar_chart": {"wifi_retries": 0, "signal": 0},
            "anomalies_bar_chart": {
                "high_wifi_retries": 1,
                "weak_signal": 1,
                "low_phy_rate": 1
            }
        }));
    }
    for _ in 0..7 {
        mixed_snaps.push(json!({
            "bssid": "02:00:00:00:04:b1",
            "essid": "ssid-2",
            "radio_name": "wifi1",
            "radio": "na",
            "num_sta": 5,
            "reasons_bar_chart": {"wifi_retries": 0, "signal": 0},
            "anomalies_bar_chart": {"high_wifi_retries": 2, "weak_signal": 0}
        }));
    }
    let r_mixed = run_vaps(mixed_snaps);
    assert!(
        r_mixed
            .rules_evaluated
            .contains("ap_health.vap_anomalies_persistent")
    );
    let mixed_findings: Vec<_> = r_mixed
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.vap_anomalies_persistent")
        .collect();
    assert_eq!(
        mixed_findings.len(),
        1,
        "7/7 usable anomalies_bar_chart observations must fire independently of 3 sentinel-excluded snapshots: {:#?}",
        r_mixed.findings
    );
    let mf = mixed_findings[0];
    assert!(
        mf.summary
            .contains("anomalies_bar_chart.high_wifi_retries (7/7, max=2)"),
        "must use independent anomalies_obs=7 denominator (7/7), not shared 7/10: {}",
        mf.summary
    );
    assert!(
        mf.evidence()
            .iter()
            .any(|e| e.name == "num_sta range" && e.value == "0..=5"),
        "evidence must record num_sta min/max range: {:#?}",
        mf.evidence()
    );
    assert!(
        mf.evidence().iter().any(|e| e.name == "metric independence"
            && e.value.contains("high_wifi_retries")
            && e.value.contains("no_dhcp_response")),
        "I7 evidence must distinguish RF vs L2/L3 keys: {:#?}",
        mf.evidence()
    );
    assert!(
        mf.falsifier.contains("reasons_bar_chart.wifi_retries")
            && mf
                .falsifier
                .contains("anomalies_bar_chart.high_wifi_retries")
            && mf.falsifier.contains("reasons_bar_chart.signal")
            && mf.falsifier.contains("anomalies_bar_chart.weak_signal")
            && mf.falsifier.contains("reasons_bar_chart.phy_rate")
            && mf.falsifier.contains("anomalies_bar_chart.low_phy_rate"),
        "falsifier must name both reasons_bar_chart and anomalies_bar_chart sibling keys: {}",
        mf.falsifier
    );

    // 5. multi-BSSID separation + no same-snapshot double-counting:
    //    (a) Two distinct BSSIDs on the same (device, radio_name, essid) stay separate so 100%
    //        anomaly on BSSID A is not diluted by clean BSSID B.
    //    (b) Duplicate rows with the same BSSID C appearing twice in 3 of 6 snapshots (= 6 raw
    //        rows across only 3 distinct snapshots) do NOT clear MIN_SAMPLES = 6.
    let run_multi_vaps = |vaps_per_snap: Vec<Vec<Value>>| {
        let log: Vec<Map<String, Value>> = vaps_per_snap
            .into_iter()
            .map(|vap_list| {
                let mut m = Map::new();
                m.insert(
                    "stat_device".to_string(),
                    json!({"data": [{
                        "mac": "02:00:00:00:04:a2",
                        "name": "ap-lab",
                        "model": "APPRO6",
                        "vap_table": vap_list
                    }]}),
                );
                m
            })
            .collect();
        let inputs: Vec<_> = log
            .iter()
            .enumerate()
            .map(|(i, r)| uniscope::series::SeriesInput {
                stamp: "v",
                integrity_hash: None,
                collected_at_ms: Some(NOW + i as u64 * HR),
                responses: r,
                fetches: &[],
            })
            .collect();
        uniscope::check::run_rules_over_log(&inputs, &rs)
    };
    let multi_snaps: Vec<Vec<Value>> = (0..6)
        .map(|i| {
            let mut rows = vec![
                json!({
                    "bssid": "02:00:00:00:04:c1",
                    "essid": "ssid-shared",
                    "radio_name": "wifi1",
                    "radio": "na",
                    "num_sta": 3,
                    "reasons_bar_chart": {"wifi_retries": 3},
                    "anomalies_bar_chart": {"high_wifi_retries": 0}
                }),
                json!({
                    "bssid": "02:00:00:00:04:c2",
                    "essid": "ssid-shared",
                    "radio_name": "wifi1",
                    "radio": "na",
                    "num_sta": 3,
                    "reasons_bar_chart": {"wifi_retries": 0},
                    "anomalies_bar_chart": {"high_wifi_retries": 0}
                }),
            ];
            if i < 3 {
                // Same BSSID C emitted twice in each of 3 snapshots -> 6 raw rows, 3 snapshots.
                let dup = json!({
                    "bssid": "02:00:00:00:04:c3",
                    "essid": "ssid-dup",
                    "radio_name": "wifi1",
                    "radio": "na",
                    "num_sta": 2,
                    "reasons_bar_chart": {"wifi_retries": 4},
                    "anomalies_bar_chart": {"high_wifi_retries": 4}
                });
                rows.push(dup.clone());
                rows.push(dup);
            }
            rows
        })
        .collect();
    let r_multi = run_multi_vaps(multi_snaps);
    let multi_findings: Vec<_> = r_multi
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.vap_anomalies_persistent")
        .collect();
    assert_eq!(
        multi_findings.len(),
        1,
        "only BSSID A (04:c1) should fire; BSSID B (04:c2) is clean and BSSID C (04:c3) has only 3 distinct snapshots: {:#?}",
        multi_findings
    );
    assert!(
        multi_findings[0].summary.contains("02:00:00:00:04:c1")
            && multi_findings[0]
                .summary
                .contains("reasons_bar_chart.wifi_retries (6/6, max=3)"),
        "BSSID A must stay un-diluted at 6/6: {}",
        multi_findings[0].summary
    );
    assert!(
        r_multi.indeterminate.iter().any(|ind| {
            ind.rule == "ap_health.vap_anomalies_persistent"
                && ind.reason.contains("02:00:00:00:04:c3")
                && ind.reason.contains("reasons_obs=3")
                && ind.reason.contains("anomalies_obs=3")
        }),
        "duplicate BSSID C rows in 3 snapshots must dedupe to 3 obs (< 6) and emit per-VAP Indeterminate: {:#?}",
        r_multi.indeterminate
    );

    // 6. Per-VAP Indeterminate: 6 site snapshots where a VAP has sentinel-excluded
    //    `anomalies_bar_chart` and absent `reasons_bar_chart` emits per-VAP Indeterminate naming
    //    sentinel exclusions and does NOT mark `rules_evaluated`.
    let sentinel_only_snaps: Vec<Value> = (0..6)
        .map(|_| {
            json!({
                "bssid": "02:00:00:00:04:d1",
                "essid": "ssid-empty",
                "radio_name": "wifi1",
                "radio": "na",
                "num_sta": 0,
                "anomalies_bar_chart": {
                    "high_wifi_retries": 1,
                    "weak_signal": 1,
                    "low_phy_rate": 1
                }
            })
        })
        .collect();
    let r_sentinel_only = run_vaps(sentinel_only_snaps);
    assert!(
        !r_sentinel_only
            .rules_evaluated
            .contains("ap_health.vap_anomalies_persistent"),
        "when neither chart reaches >= 6 usable obs, rule must NOT be marked evaluated"
    );
    assert!(
        !r_sentinel_only
            .findings
            .iter()
            .any(|f| f.rule == "ap_health.vap_anomalies_persistent"),
        "sentinel-only VAP must NOT fire: {:#?}",
        r_sentinel_only.findings
    );
    assert!(
        r_sentinel_only.indeterminate.iter().any(|ind| {
            ind.rule == "ap_health.vap_anomalies_persistent"
                && ind.subject.is_some()
                && ind.reason.contains("reasons_obs=0")
                && ind.reason.contains("anomalies_obs=0")
                && ind.reason.contains("sentinel_excluded=6")
        }),
        "must emit per-VAP Indeterminate naming reasons_obs, anomalies_obs, and sentinel_excluded: {:#?}",
        r_sentinel_only.indeterminate
    );
}

#[test]
fn corroborate_radar_events_attaches_recent_matching_evidence_without_changing_verdict() {
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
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
    );

    let now_ms: u64 = 1_788_000_000_000;
    let hour_ms: u64 = 3_600_000;
    let radar_event = |id: &str, ts_ms: u64, record: Value| uniscope::events::StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(now_ms),
        id: id.to_string(),
        ts_ms,
        record,
    };

    // Negative controls: >24h old radar event for same AP + recent radar event
    // for a different AP must NOT attach corroboration.
    let rs = Ruleset::embedded().expect("shipped default parses");
    let mut report_no_match = run_rules(&responses, &rs, Some(now_ms));
    let finding_before = report_no_match
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_not_in_effect")
        .expect("channel_not_in_effect should fire");
    let orig_sev = finding_before.severity;
    let orig_conf = finding_before.confidence;
    let orig_ev_len = finding_before.evidence().len();

    let non_matching_events = vec![
        radar_event(
            "evt-stale",
            now_ms - 25 * hour_ms,
            json!({
                "key": "AP_DETECTED_RADAR_V2",
                "parameters": {"DEVICE": {"id": "aa:bb:cc:dd:ee:01"}}
            }),
        ),
        radar_event(
            "evt-other-ap",
            now_ms - hour_ms,
            json!({
                "key": "AP_DETECTED_RADAR_V2",
                "parameters": {"DEVICE": {"id": "aa:bb:cc:dd:ee:99", "name": "other-ap"}}
            }),
        ),
    ];
    uniscope::check::corroborate_radar_events(
        &mut report_no_match,
        &non_matching_events,
        Some(now_ms),
    );
    let f_no_match = report_no_match
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_not_in_effect")
        .unwrap();
    assert_eq!(
        f_no_match.evidence().len(),
        orig_ev_len,
        "stale (>24h) or other-AP radar events must NOT attach evidence"
    );

    // Positive case: two matching radar events within 24h (one with uppercase/dash
    // MAC formatting, one newer via top-level `ap`) -> newest matching event is
    // appended as evidence, and severity/confidence remain unchanged.
    let mut report_match = run_rules(&responses, &rs, Some(now_ms));
    let matching_events = vec![
        radar_event(
            "evt-older",
            now_ms - 6 * hour_ms,
            json!({
                "key": "AP_DETECTED_RADAR_V2",
                "parameters": {"DEVICE": {"id": "AA-BB-CC-DD-EE-01"}}
            }),
        ),
        radar_event(
            "evt-newest",
            now_ms - 2 * hour_ms,
            json!({
                "key": "AP_DETECTED_RADAR_V2",
                "ap": "aa:bb:cc:dd:ee:01"
            }),
        ),
    ];
    uniscope::check::corroborate_radar_events(&mut report_match, &matching_events, Some(now_ms));
    let f_match = report_match
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_not_in_effect")
        .unwrap();
    assert_eq!(f_match.severity, orig_sev, "severity must not change");
    assert_eq!(f_match.confidence, orig_conf, "confidence must not change");
    assert_eq!(f_match.evidence().len(), orig_ev_len + 1);
    let radar_ev = f_match.evidence().last().unwrap();
    assert_eq!(radar_ev.name, "radar event corroboration");
    assert_eq!(radar_ev.source, "events/all");
    assert!(
        radar_ev.value.contains("AP_DETECTED_RADAR_V2")
            && radar_ev.value.contains("evt-newest")
            && radar_ev.value.contains("event testimony, not causal proof"),
        "unexpected radar evidence value: {}",
        radar_ev.value
    );
}

#[test]
fn collector_transport_health_thresholds_and_controls() {
    use uniscope::check::{
        Confidence, RULE_COLLECTOR_TRANSPORT_FAILURES, Severity, SleClass,
        collector_transport_health,
    };
    use uniscope::events::CollectorRun;

    let ok_run = |ts: u64| CollectorRun {
        ts_ms: Some(ts),
        mode: "snapshot".to_string(),
        ok: true,
        error: None,
    };
    let fail_run = |ts: u64, err: &str| CollectorRun {
        ts_ms: Some(ts),
        mode: "snapshot+events".to_string(),
        ok: false,
        error: Some(err.to_string()),
    };

    // Empty and all-ok runs return None.
    assert!(collector_transport_health(&[], 0).is_none());
    let all_ok: Vec<CollectorRun> = (0..20).map(|i| ok_run(NOW + i * HR)).collect();
    assert!(collector_transport_health(&all_ok, 0).is_none());

    // 1 of 20 failed (5% < 10%) -> Info.
    let mut one_of_twenty: Vec<CollectorRun> = (0..19).map(|i| ok_run(NOW + i * HR)).collect();
    one_of_twenty.push(fail_run(NOW + 19 * HR, "HTTP 503 Service Unavailable"));
    let info = collector_transport_health(&one_of_twenty, 0).expect("1/20 must emit Info");
    assert_eq!(info.rule, RULE_COLLECTOR_TRANSPORT_FAILURES);
    assert_eq!(info.sle, SleClass::Meta);
    assert_eq!(info.severity, Severity::Info);
    assert_eq!(info.confidence, Confidence::High);
    assert!(info.summary.contains("1 of 20"), "{}", info.summary);
    assert!(
        info.summary.contains("HTTP 503 Service Unavailable"),
        "{}",
        info.summary
    );
    assert!(!info.falsifier.trim().is_empty());

    // 2 of 20 failed (10% >= 10%) -> Warn.
    let mut two_of_twenty: Vec<CollectorRun> = (0..18).map(|i| ok_run(NOW + i * HR)).collect();
    two_of_twenty.push(fail_run(NOW + 18 * HR, "connection reset by peer"));
    two_of_twenty.push(fail_run(NOW + 19 * HR, "Request timed out after 30s"));
    let warn = collector_transport_health(&two_of_twenty, 1).expect("2/20 must emit Warn");
    assert_eq!(warn.rule, RULE_COLLECTOR_TRANSPORT_FAILURES);
    assert_eq!(warn.sle, SleClass::Meta);
    assert_eq!(warn.severity, Severity::Warn);
    assert_eq!(warn.confidence, Confidence::High);
    assert!(warn.summary.contains("2 of 20"), "{}", warn.summary);
    assert!(
        warn.summary.contains("Request timed out after 30s"),
        "{}",
        warn.summary
    );
    assert!(
        warn.evidence().iter().any(|e| e.name == "malformed_lines"),
        "unparsable count should appear in evidence: {:?}",
        warn.evidence()
    );
    assert!(!warn.falsifier.trim().is_empty());

    // Zero failures but unparsable torn lines -> Info (rule 3a).
    let torn_only = collector_transport_health(&all_ok, 2).expect("torn lines must surface");
    assert_eq!(torn_only.severity, Severity::Info);
    assert!(torn_only.summary.contains("2 malformed"));
}

#[test]
fn airtime_not_self_sustained_deduplicates_cotemporal_snapshots_and_drops_conflicts() {
    let rs = Ruleset::embedded().unwrap();
    let make_snap = |cu_total: u64| {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:c4:01",
                "name": "ap-office",
                "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "ht": "80"}],
                "radio_table_stats": [{
                    "name": "wifi1",
                    "radio": "na",
                    "channel": 36,
                    "ht": "80",
                    "cu_total": cu_total,
                    "cu_self_rx": 5,
                    "cu_self_tx": 5
                }]
            }]}),
        );
        m
    };

    // 1. Six snapshots carrying the IDENTICAL collected_at_ms must collapse to 1 sample
    //    (< 6 required) -> Indeterminate, NEVER firing "sustained".
    let dup_snaps: Vec<Map<String, Value>> = (0..6).map(|_| make_snap(60)).collect();
    let stamps = ["s0", "s1", "s2", "s3", "s4", "s5"];
    let dup_inputs: Vec<_> = dup_snaps
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: stamps[i],
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&dup_inputs, &rs);
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "capacity.airtime_not_self_sustained"),
        "6 duplicate co-temporal snapshots must never fire sustained airtime: {:#?}",
        r.findings
    );
    assert!(
        !r.rules_evaluated
            .contains("capacity.airtime_not_self_sustained"),
        "1 distinct timestamp must not mark airtime_not_self_sustained evaluated"
    );
    let indet = r
        .indeterminate
        .iter()
        .find(|i| i.rule == "capacity.airtime_not_self_sustained")
        .expect("expected Indeterminate for collapsed co-temporal airtime samples");
    assert!(
        indet.reason.contains("1 of 6 required"),
        "expected collapsed count '1 of 6 required', got: {}",
        indet.reason
    );

    // 2. Six distinct timestamps plus one conflicting co-temporal timestamp:
    //    the conflicting timestamp is dropped and reported in finding evidence.
    let mut mixed_snaps: Vec<(u64, &str, Map<String, Value>)> = (0..6)
        .map(|i| (NOW + i * HR, stamps[i as usize], make_snap(60)))
        .collect();
    let conflict_ts = NOW + 6 * HR;
    mixed_snaps.push((conflict_ts, "c1", make_snap(60)));
    mixed_snaps.push((conflict_ts, "c2", make_snap(85)));
    let mixed_inputs: Vec<_> = mixed_snaps
        .iter()
        .map(|(ts, stamp, r)| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*ts),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&mixed_inputs, &rs);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule == "capacity.airtime_not_self_sustained")
        .expect("6 valid timestamps should fire sustained airtime");
    assert!(
        f.evidence()
            .iter()
            .any(|e| e.name == "co-temporal conflicts dropped" && e.value.contains("1 timestamp")),
        "expected co-temporal conflict evidence, got: {:#?}",
        f.evidence()
    );

    // 3. Below-threshold median with a dropped co-temporal conflict emits an
    //    Indeterminate noting the unorderable timestamp rather than staying silent.
    let mut below_log: Vec<(u64, String, Map<String, Value>)> = Vec::new();
    for i in 0..6u64 {
        below_log.push((NOW + i * HR, format!("b{i}"), make_snap(20)));
    }
    below_log.push((NOW + 6 * HR, "b6a".to_string(), make_snap(20)));
    below_log.push((NOW + 6 * HR, "b6b".to_string(), make_snap(80)));
    let below_inputs: Vec<_> = below_log
        .iter()
        .map(|(ts, stamp, r)| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*ts),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&below_inputs, &rs);
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "capacity.airtime_not_self_sustained")
    );
    assert!(
        r.indeterminate.iter().any(|i| {
            i.rule == "capacity.airtime_not_self_sustained"
                && i.reason.contains("1 co-temporal timestamp")
        }),
        "expected below-threshold conflict Indeterminate, got: {:#?}",
        r.indeterminate
    );
}

#[test]
fn port_speed_renegotiated_deduplicates_cotemporal_and_drops_conflicts() {
    let rs = Ruleset::embedded().unwrap();
    let snap = |speed: u64| {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:01:e9",
                "name": "sw1",
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": speed}]
            }]}),
        );
        m
    };

    // 1. Two agreeing observations at the IDENTICAL collected_at_ms collapse to
    //    1 sample -> < 2 comparable observations -> Indeterminate, NOT evaluated.
    let dup = [(NOW, "p0", snap(1000)), (NOW, "p1", snap(1000))];
    let dup_inputs: Vec<_> = dup
        .iter()
        .map(|(ts, stamp, r)| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*ts),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&dup_inputs, &rs);
    assert!(
        !r.rules_evaluated
            .contains("ap_health.port_speed_renegotiated"),
        "co-temporal duplicates must collapse to 1 sample and not evaluate"
    );
    assert!(
        r.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.port_speed_renegotiated"),
        "expected Indeterminate when co-temporal duplicates leave < 2 samples"
    );

    // 2. Conflicting speeds at the same collected_at_ms between two stable
    //    1000 Mbps observations must be dropped as unorderable rather than
    //    firing a fake port_speed_renegotiated finding.
    let conflict = [
        (NOW, "c0", snap(1000)),
        (NOW + HR, "c1a", snap(1000)),
        (NOW + HR, "c1b", snap(100)),
        (NOW + 2 * HR, "c2", snap(1000)),
    ];
    let conflict_inputs: Vec<_> = conflict
        .iter()
        .map(|(ts, stamp, r)| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*ts),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&conflict_inputs, &rs);
    assert!(
        r.rules_evaluated
            .contains("ap_health.port_speed_renegotiated")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.port_speed_renegotiated"),
        "conflicting co-temporal port speeds must not trigger a fake renegotiation: {:#?}",
        r.findings
    );
    assert!(
        r.indeterminate.iter().any(|i| {
            i.rule == "ap_health.port_speed_renegotiated"
                && i.reason.contains("1 co-temporal timestamp")
        }),
        "expected dropped co-temporal conflict Indeterminate, got: {:#?}",
        r.indeterminate
    );
}

#[test]
fn device_reboot_observed_drops_cotemporal_uptime_conflicts_without_fake_reboot() {
    let rs = Ruleset::embedded().unwrap();
    let snap = |uptime: u64| {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:01:e8",
                "name": "ap1",
                "state": 1,
                "uptime": uptime
            }]}),
        );
        m
    };

    // 1. Conflicting uptimes at the same collected_at_ms between two monotonic
    //    observations must be dropped as unorderable rather than firing a fake reboot.
    let log = [
        (NOW, "s0", snap(5_000)),
        (NOW + HR, "s1a", snap(8_600)),
        (NOW + HR, "s1b", snap(100)),
        (NOW + 2 * HR, "s2", snap(12_200)),
    ];
    let inputs: Vec<_> = log
        .iter()
        .map(|(ts, stamp, r)| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*ts),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&inputs, &rs);
    assert!(
        r.rules_evaluated
            .contains("ap_health.device_reboot_observed")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.device_reboot_observed"),
        "conflicting co-temporal uptimes must not trigger a fake reboot: {:#?}",
        r.findings
    );
    let indet = r
        .indeterminate
        .iter()
        .find(|i| i.rule == "ap_health.device_reboot_observed")
        .expect("dropped co-temporal conflict must be surfaced as Indeterminate");
    assert!(
        indet.reason.contains("1 co-temporal timestamp"),
        "unexpected conflict indeterminate reason: {}",
        indet.reason
    );

    // 2. Only two snapshots at the IDENTICAL collected_at_ms with conflicting uptimes:
    //    dropped as unorderable -> Indeterminate, NOT evaluated, NO fake reboot.
    let only_conflict = [(NOW, "c1", snap(10_000)), (NOW, "c2", snap(100))];
    let only_inputs: Vec<_> = only_conflict
        .iter()
        .map(|(ts, stamp, r)| uniscope::series::SeriesInput {
            stamp,
            integrity_hash: None,
            collected_at_ms: Some(*ts),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&only_inputs, &rs);
    assert!(
        !r.rules_evaluated
            .contains("ap_health.device_reboot_observed")
    );
    assert!(
        !r.findings
            .iter()
            .any(|f| f.rule == "ap_health.device_reboot_observed")
    );
    let indet = r
        .indeterminate
        .iter()
        .find(|i| i.rule == "ap_health.device_reboot_observed")
        .expect("conflict-only pair must emit Indeterminate");
    assert!(
        indet.reason.contains("1 co-temporal timestamp"),
        "unexpected conflict-only indeterminate reason: {}",
        indet.reason
    );
}

#[test]
fn ap_health_per_entity_indeterminate_for_undersampled_siblings() {
    use uniscope::check::Subject;

    let rs = Ruleset::embedded().unwrap();

    // Device A has 3 comparable observations (both port_table and uptime).
    // Device B appears only in the 3rd snapshot (1 comparable observation).
    // Device C appears in all 3 snapshots with missing port up/speed and missing uptime.
    let s0 = {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [
                {
                    "mac": "02:00:00:00:0a:01",
                    "name": "dev-a",
                    "state": 1,
                    "uptime": 10_000,
                    "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
                },
                {
                    "mac": "02:00:00:00:0c:03",
                    "name": "dev-c",
                    "state": 1,
                    "port_table": [{"port_idx": 1, "name": "Port 1"}]
                }
            ]}),
        );
        m
    };
    let s1 = {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [
                {
                    "mac": "02:00:00:00:0a:01",
                    "name": "dev-a",
                    "state": 1,
                    "uptime": 13_600,
                    "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
                },
                {
                    "mac": "02:00:00:00:0c:03",
                    "name": "dev-c",
                    "state": 1,
                    "port_table": [{"port_idx": 1, "name": "Port 1"}]
                }
            ]}),
        );
        m
    };
    let s2 = {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [
                {
                    "mac": "02:00:00:00:0a:01",
                    "name": "dev-a",
                    "state": 1,
                    "uptime": 17_200,
                    "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
                },
                {
                    "mac": "02:00:00:00:0b:02",
                    "name": "dev-b",
                    "state": 1,
                    "uptime": 5_000,
                    "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]
                },
                {
                    "mac": "02:00:00:00:0c:03",
                    "name": "dev-c",
                    "state": 1,
                    "port_table": [{"port_idx": 1, "name": "Port 1"}]
                }
            ]}),
        );
        m
    };

    let log = [s0, s1, s2];
    let inputs: Vec<_> = log
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r = uniscope::check::run_rules_over_log(&inputs, &rs);

    // 1. port_speed_renegotiated: Device A evaluated, AND one site-scoped Indeterminate
    //    accounts for Device B (1 obs) + Device C (missing up/speed) = 2 unassessable ports.
    assert!(
        r.rules_evaluated
            .contains("ap_health.port_speed_renegotiated")
    );
    let port_indets: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == "ap_health.port_speed_renegotiated")
        .collect();
    assert_eq!(
        port_indets.len(),
        1,
        "expected exactly one site-scoped port Indeterminate, got: {port_indets:#?}"
    );
    assert_eq!(
        port_indets[0].subject,
        Some(Subject::Site {
            scope: "ports".to_string()
        })
    );
    assert!(
        port_indets[0].reason.contains("2 observed port(s)"),
        "expected 2 unassessable ports in reason, got: {}",
        port_indets[0].reason
    );

    // 2. device_reboot_observed: Device A evaluated, AND one site-scoped Indeterminate
    //    accounts for Device B (1 obs) + Device C (missing uptime) = 2 unassessable devices.
    assert!(
        r.rules_evaluated
            .contains("ap_health.device_reboot_observed")
    );
    let reboot_indets: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == "ap_health.device_reboot_observed")
        .collect();
    assert_eq!(
        reboot_indets.len(),
        1,
        "expected exactly one site-scoped device Indeterminate, got: {reboot_indets:#?}"
    );
    assert_eq!(
        reboot_indets[0].subject,
        Some(Subject::Site {
            scope: "devices".to_string()
        })
    );
    assert!(
        reboot_indets[0].reason.contains("2 observed device(s)"),
        "expected 2 unassessable devices in reason, got: {}",
        reboot_indets[0].reason
    );
}

#[test]
fn tx_power_auto_or_max_multi_ap_solo_ap_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Single-AP site with auto/max -> stays silent and marks evaluated.
    let mut solo = Map::new();
    solo.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:f1:01",
            "name": "solo-ap",
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 36, "tx_power_mode": "auto", "max_txpower": 24}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "tx_power": 24}]
        }]}),
    );
    let r_solo = run_rules(&solo, &rs, Some(NOW));
    assert!(
        r_solo
            .rules_evaluated
            .contains("governance.tx_power_auto_or_max")
    );
    assert!(
        !r_solo
            .findings
            .iter()
            .any(|f| f.rule == "governance.tx_power_auto_or_max"),
        "solo AP must not trigger governance.tx_power_auto_or_max"
    );

    // 1b. Present stat/device with 0 radios (switch-only or empty data) -> Indeterminate, not silent.
    let mut no_radios = Map::new();
    no_radios.insert("stat_device".to_string(), json!({"data": []}));
    let r_empty = run_rules(&no_radios, &rs, Some(NOW));
    assert!(
        !r_empty
            .rules_evaluated
            .contains("governance.tx_power_auto_or_max")
    );
    assert!(
        r_empty
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.tx_power_auto_or_max"),
        "empty stat/device must emit Indeterminate for governance.tx_power_auto_or_max"
    );

    // 2. Multi-AP site: auto fires, manual-at-max fires, manual-below-max quiet, missing fields -> Indeterminate.
    let mut multi = Map::new();
    multi.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:f1:01",
                "name": "ap-1",
                "radio_table": [
                    {"name": "wifi0", "radio": "ng", "channel": 1, "tx_power_mode": "auto", "max_txpower": 22},
                    {"name": "wifi1", "radio": "na", "channel": 36, "tx_power_mode": "custom", "max_txpower": 24}
                ],
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "channel": 1, "tx_power": 22},
                    {"name": "wifi1", "radio": "na", "channel": 36, "tx_power": 24}
                ]
            },
            {
                "mac": "02:00:00:00:f1:02",
                "name": "ap-2",
                "radio_table": [
                    {"name": "wifi0", "radio": "ng", "channel": 6, "tx_power_mode": "custom", "max_txpower": 22},
                    {"name": "wifi1", "radio": "na", "channel": 149}
                ],
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "channel": 6, "tx_power": 12},
                    {"name": "wifi1", "radio": "na", "channel": 149}
                ]
            }
        ]}),
    );
    let r_multi = run_rules(&multi, &rs, Some(NOW));
    assert!(
        r_multi
            .rules_evaluated
            .contains("governance.tx_power_auto_or_max")
    );
    let findings: Vec<_> = r_multi
        .findings
        .iter()
        .filter(|f| f.rule == "governance.tx_power_auto_or_max")
        .collect();
    assert_eq!(
        findings.len(),
        2,
        "expected auto + at-max findings: {findings:#?}"
    );
    for f in &findings {
        assert_eq!(f.severity, Severity::Info);
        assert_eq!(f.confidence, Confidence::High);
        assert!(!f.evidence().is_empty());
        assert!(!f.falsifier.is_empty());
    }
    let indets: Vec<_> = r_multi
        .indeterminate
        .iter()
        .filter(|i| i.rule == "governance.tx_power_auto_or_max")
        .collect();
    assert_eq!(
        indets.len(),
        1,
        "missing tx_power_mode and tx_power/max_txpower must emit per-radio Indeterminate: {indets:#?}"
    );
}

#[test]
fn tx_power_band_imbalance_eirp_conducted_topology_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Multi-AP: AP1 has EIRP delta 4 dB (< 6) -> Warn; AP2 has conducted delta 5 dB (< 6) -> Warn;
    //    AP3 has EIRP delta 8 dB (>= 6) -> quiet.
    let mut multi = Map::new();
    multi.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:f2:01",
                "name": "ap-eirp-bad",
                "radio_table": [
                    {"name": "wifi0", "radio": "ng", "antenna_gain": 4},
                    {"name": "wifi1", "radio": "na", "antenna_gain": 6}
                ],
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "tx_power": 18, "gain": 4},
                    {"name": "wifi1", "radio": "na", "tx_power": 20, "gain": 6}
                ]
            },
            {
                "mac": "02:00:00:00:f2:02",
                "name": "ap-conducted-bad",
                "radio_table": [
                    {"name": "wifi0", "radio": "ng"},
                    {"name": "wifi1", "radio": "na"}
                ],
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "tx_power": 15},
                    {"name": "wifi1", "radio": "na", "tx_power": 20}
                ]
            },
            {
                "mac": "02:00:00:00:f2:03",
                "name": "ap-balanced",
                "radio_table": [
                    {"name": "wifi0", "radio": "ng", "antenna_gain": 4},
                    {"name": "wifi1", "radio": "na", "antenna_gain": 6}
                ],
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "tx_power": 12, "gain": 4},
                    {"name": "wifi1", "radio": "na", "tx_power": 18, "gain": 6}
                ]
            }
        ]}),
    );
    let r_multi = run_rules(&multi, &rs, Some(NOW));
    assert!(
        r_multi
            .rules_evaluated
            .contains("governance.tx_power_band_imbalance")
    );
    let findings: Vec<_> = r_multi
        .findings
        .iter()
        .filter(|f| f.rule == "governance.tx_power_band_imbalance")
        .collect();
    assert_eq!(
        findings.len(),
        2,
        "expected 2 imbalanced APs: {findings:#?}"
    );
    for f in &findings {
        assert_eq!(f.severity, Severity::Warn);
        assert_eq!(f.confidence, Confidence::Medium);
    }
    assert!(
        findings[0]
            .evidence()
            .iter()
            .any(|e| e.name == "power basis" && e.value.contains("EIRP")),
        "EIRP basis must be explicitly labeled"
    );
    assert!(
        findings[1]
            .evidence()
            .iter()
            .any(|e| e.name == "power basis" && e.value.contains("conducted")),
        "conducted basis must be explicitly labeled"
    );

    // The path-loss figure the finding quotes is arithmetic, so check it:
    // 20*log10(f5/f2) over the edges of the two bands' channel centres.
    let loss_gap = |f5: f64, f2: f64| 20.0 * (f5 / f2).log10();
    let quoted = format!(
        "about {:.1} to {:.1} dB lower",
        loss_gap(5180.0, 2462.0),
        loss_gap(5825.0, 2412.0)
    );
    assert_eq!(quoted, "about 6.5 to 7.7 dB lower");
    for f in &findings {
        assert!(f.summary.contains(&quoted), "{}", f.summary);
    }

    // 2. Single-AP site with imbalance -> Severity::Info (not Warn).
    let mut solo = Map::new();
    solo.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:f2:09",
            "name": "solo-ap",
            "radio_table_stats": [
                {"name": "wifi0", "radio": "ng", "tx_power": 20},
                {"name": "wifi1", "radio": "na", "tx_power": 20}
            ]
        }]}),
    );
    let r_solo = run_rules(&solo, &rs, Some(NOW));
    let f_solo = r_solo
        .findings
        .iter()
        .find(|f| f.rule == "governance.tx_power_band_imbalance")
        .expect("solo AP imbalance should emit Info");
    assert_eq!(f_solo.severity, Severity::Info);

    // 3. No comparable ng + na power -> Indeterminate.
    let mut no_pair = Map::new();
    no_pair.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:f2:0a",
            "name": "single-band-ap",
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "tx_power": 20}]
        }]}),
    );
    let r_indet = run_rules(&no_pair, &rs, Some(NOW));
    assert!(
        !r_indet
            .rules_evaluated
            .contains("governance.tx_power_band_imbalance")
    );
    assert!(
        r_indet
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.tx_power_band_imbalance")
    );
}

#[test]
fn own_site_channel_overlap_mesh_exclusion_pigeonhole_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();

    // 1. 5 GHz bonded overlap (ch 36 @ 80 MHz vs ch 44 @ 40 MHz) -> Warn,
    //    AND wireless mesh parent-child on ch 149 -> EXCLUDED (no false positive!).
    let mut snap = Map::new();
    snap.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:f3:01",
                "name": "ap-a",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "bw": 80}]
            },
            {
                "mac": "02:00:00:00:f3:02",
                "name": "ap-b",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44, "bw": 40}]
            },
            {
                "mac": "02:00:00:00:f3:03",
                "name": "mesh-parent",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149, "bw": 80}]
            },
            {
                "mac": "02:00:00:00:f3:04",
                "name": "mesh-child",
                "uplink": {"type": "wireless", "channel": 149},
                "uplink_ap_mac": "02:00:00:00:f3:03",
                "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149, "bw": 80}]
            }
        ]}),
    );
    let r = run_rules(&snap, &rs, Some(NOW));
    assert!(
        r.rules_evaluated
            .contains("capacity.own_site_channel_overlap")
    );
    let overlaps: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule == "capacity.own_site_channel_overlap")
        .collect();
    assert_eq!(
        overlaps.len(),
        1,
        "only ap-a/ap-b should fire; mesh parent-child must be excluded: {overlaps:#?}"
    );
    assert_eq!(overlaps[0].severity, Severity::Info);
    assert_eq!(overlaps[0].confidence, Confidence::Medium);
    // Airtime and retry share decide the severity here, and they are trailing
    // averages: the finding says what window they cover (rule 5).
    assert!(
        overlaps[0]
            .evidence()
            .iter()
            .any(|e| e.name == "corroboration"
                && e.value
                    .contains("a window the controller does not document")),
        "{:#?}",
        overlaps[0].evidence()
    );
    assert!(
        !overlaps[0]
            .evidence()
            .iter()
            .any(|e| e.value.contains("avoidable")),
        "evidence must not call uncorroborated overlap 'avoidable': {:#?}",
        overlaps[0].evidence()
    );

    // 1b. Only ONE overlapping radio elevated -> still Info/Medium; BOTH elevated -> Warn/Medium!
    let mut one_elev = Map::new();
    one_elev.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:f3:01",
                "name": "ap-a",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{
                    "name": "wifi1", "radio": "na", "channel": 36, "bw": 80,
                    "cu_total": 70, "cu_self_rx": 2, "cu_self_tx": 2, "tx_retries_pct": 30.0
                }]
            },
            {
                "mac": "02:00:00:00:f3:02",
                "name": "ap-b",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{
                    "name": "wifi1", "radio": "na", "channel": 44, "bw": 40,
                    "cu_total": 10, "cu_self_rx": 2, "cu_self_tx": 2, "tx_retries_pct": 1.0
                }]
            }
        ]}),
    );
    let r_one_elev = run_rules(&one_elev, &rs, Some(NOW));
    let f_one_elev = r_one_elev
        .findings
        .iter()
        .find(|f| f.rule == "capacity.own_site_channel_overlap")
        .expect("one-side elevated overlap must still emit Info");
    assert_eq!(f_one_elev.severity, Severity::Info);
    assert_eq!(f_one_elev.confidence, Confidence::Medium);

    let mut both_elev = Map::new();
    both_elev.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": "02:00:00:00:f3:01",
                "name": "ap-a",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{
                    "name": "wifi1", "radio": "na", "channel": 36, "bw": 80,
                    "cu_total": 70, "cu_self_rx": 2, "cu_self_tx": 2, "tx_retries_pct": 2.0
                }]
            },
            {
                "mac": "02:00:00:00:f3:02",
                "name": "ap-b",
                "uplink": {"type": "wire"},
                "radio_table_stats": [{
                    "name": "wifi1", "radio": "na", "channel": 44, "bw": 40,
                    "cu_total": 10, "cu_self_rx": 2, "cu_self_tx": 2, "tx_retries_pct": 30.0
                }]
            }
        ]}),
    );
    let r_both_elev = run_rules(&both_elev, &rs, Some(NOW));
    let f_both_elev = r_both_elev
        .findings
        .iter()
        .find(|f| f.rule == "capacity.own_site_channel_overlap")
        .expect("both-sides elevated overlap must upgrade to Warn");
    assert_eq!(f_both_elev.severity, Severity::Warn);
    assert_eq!(f_both_elev.confidence, Confidence::Medium);

    // 2. 2.4 GHz: uncorroborated overlap is Info/Medium on both 3-AP and 4-AP sites.
    let make_ng = |channels: &[u16]| {
        let devs: Vec<Value> = channels
            .iter()
            .enumerate()
            .map(|(idx, &ch)| {
                json!({
                    "mac": format!("02:00:00:00:f4:{:02x}", idx + 1),
                    "name": format!("ap-{idx}"),
                    "uplink": {"type": "wire"},
                    "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": ch, "bw": 20}]
                })
            })
            .collect();
        let mut m = Map::new();
        m.insert("stat_device".to_string(), json!({"data": devs}));
        m
    };
    let r_3ap = run_rules(&make_ng(&[1, 11, 11]), &rs, Some(NOW));
    let f_3ap = r_3ap
        .findings
        .iter()
        .find(|f| f.rule == "capacity.own_site_channel_overlap")
        .expect("3-AP 2.4 GHz overlap must fire");
    assert_eq!(f_3ap.severity, Severity::Info);
    assert_eq!(f_3ap.confidence, Confidence::Medium);

    let r_4ap = run_rules(&make_ng(&[1, 6, 11, 11]), &rs, Some(NOW));
    let f_4ap = r_4ap
        .findings
        .iter()
        .find(|f| f.rule == "capacity.own_site_channel_overlap")
        .expect("4-AP 2.4 GHz overlap must fire");
    assert_eq!(
        f_4ap.severity,
        Severity::Info,
        "4+ 2.4 GHz APs must report pigeonhole overlap at Info"
    );

    // 3. Fewer than 2 radios with known (band, channel, width_mhz) -> Indeterminate.
    let mut one_radio = Map::new();
    one_radio.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:f3:99",
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36, "bw": 80}]
        }]}),
    );
    let r_indet = run_rules(&one_radio, &rs, Some(NOW));
    assert!(
        !r_indet
            .rules_evaluated
            .contains("capacity.own_site_channel_overlap")
    );
    assert!(
        r_indet
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.own_site_channel_overlap")
    );
}

#[test]
fn neighbor_cci_strong_vantage_corroboration_stale_and_empty_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let ap1 = "02:00:00:00:f5:01";
    let ap2 = "02:00:00:00:f5:02";

    // 1. Uncorroborated strong fresh neighbor on ap1 -> Info; stale (>300s) and other-AP vantage ignored.
    let mut uncorr = Map::new();
    uncorr.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": ap1,
                "name": "ap-1",
                "radio_table_stats": [{
                    "name": "wifi1", "radio": "na", "channel": 36, "bw": 40,
                    "cu_total": 15, "cu_self_rx": 3, "cu_self_tx": 2, "tx_retries_pct": 2.0
                }]
            },
            {
                "mac": ap2,
                "name": "ap-2",
                "radio_table_stats": [{
                    "name": "wifi1", "radio": "na", "channel": 149, "bw": 40,
                    "cu_total": 10, "cu_self_rx": 1, "cu_self_tx": 1, "tx_retries_pct": 1.0
                }]
            }
        ]}),
    );
    let now_s = NOW / 1_000;
    uncorr.insert(
        "stat_rogueap".to_string(),
        json!({"data": [
            {
                "ap_mac": ap1, "bssid": "aa:11:22:33:44:55", "essid": "Neighbor5G",
                "radio": "na", "channel": 40, "bw": 40, "signal": -65,
                "age": 30, "last_seen": now_s - 30
            },
            {
                "ap_mac": ap2, "bssid": "aa:11:22:33:44:66", "essid": "StaleNeighbor",
                "radio": "na", "channel": 149, "bw": 40, "signal": -60,
                "age": 12, "last_seen": now_s - 600
            }
        ]}),
    );
    let r_uncorr = run_rules(&uncorr, &rs, Some(NOW));
    assert!(
        r_uncorr
            .rules_evaluated
            .contains("capacity.neighbor_cci_strong")
    );
    let findings: Vec<_> = r_uncorr
        .findings
        .iter()
        .filter(|f| f.rule == "capacity.neighbor_cci_strong")
        .collect();
    assert_eq!(
        findings.len(),
        1,
        "only ap-1 fresh neighbor should fire: {findings:#?}"
    );
    assert_eq!(findings[0].severity, Severity::Info);
    assert_eq!(findings[0].confidence, Confidence::Medium);
    // Airtime and retry share decide the severity here, and they are trailing
    // averages: the finding says what window they cover (rule 5).
    assert!(
        findings[0]
            .evidence()
            .iter()
            .any(|e| e.name == "corroboration"
                && e.value
                    .contains("a window the controller does not document")),
        "{:#?}",
        findings[0].evidence()
    );
    assert!(
        findings[0].evidence().iter().any(|e| {
            e.name == "channels with no strong overlapping sighting in this scan"
                && e.value.contains("149")
                && e.value.contains("not a full spectrum survey")
        }),
        "unobserved channels must be labeled without claiming 'clean': {:#?}",
        findings[0].evidence()
    );
    assert!(
        !findings[0]
            .evidence()
            .iter()
            .any(|e| e.name.contains("clean") || e.value.contains("clean")),
        "neighbor_cci_strong must never call unobserved channels 'clean': {:#?}",
        findings[0].evidence()
    );

    // 1b. Unknown width_mhz must be excluded (NEVER defaulted to 20 MHz), and absent
    //     age_secs must be counted as age_unknown (NEVER claimed as verified fresh).
    let mut unknown_meta = Map::new();
    unknown_meta.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": ap1,
            "name": "ap-1",
            "radio_table_stats": [{
                "name": "wifi1", "radio": "na", "channel": 36, "bw": 40,
                "cu_total": 15, "cu_self_rx": 3, "cu_self_tx": 2, "tx_retries_pct": 2.0
            }]
        }]}),
    );
    unknown_meta.insert(
        "stat_rogueap".to_string(),
        json!({"data": [
            {
                "ap_mac": ap1, "bssid": "aa:11:22:33:44:77", "essid": "NoWidth",
                "radio": "na", "channel": 36, "signal": -60, "last_seen": now_s - 10
            },
            {
                "ap_mac": ap1, "bssid": "aa:11:22:33:44:88", "essid": "NoAge",
                "radio": "na", "channel": 40, "bw": 40, "signal": -64
            }
        ]}),
    );
    let r_meta = run_rules(&unknown_meta, &rs, Some(NOW));
    let f_meta = r_meta
        .findings
        .iter()
        .find(|f| f.rule == "capacity.neighbor_cci_strong")
        .expect("NoAge neighbor with known width should fire");
    assert!(
        f_meta.summary.contains("0 verified fresh, 1 age unknown"),
        "absent age_secs must not be reported as fresh: {}",
        f_meta.summary
    );
    assert!(
        f_meta.evidence().iter().any(|e| {
            e.name == "strong overlapping neighbors"
                && e.value.contains("0 verified fresh")
                && e.value.contains("1 with age unknown")
                && e.value.contains("1 with no channel width")
        }),
        "unknown width and unknown age must be counted separately: {:#?}",
        f_meta.evidence()
    );
    assert!(
        !f_meta.summary.contains("NoWidth"),
        "neighbor with absent width_mhz must be excluded, not defaulted to 20 MHz: {}",
        f_meta.summary
    );

    // 2. Same strong neighbor + elevated tx_retries_pct (>= 10%) -> upgraded to Warn!
    let mut corr = uncorr.clone();
    corr.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": ap1,
            "name": "ap-1",
            "radio_table_stats": [{
                "name": "wifi1", "radio": "na", "channel": 36, "bw": 40,
                "cu_total": 15, "cu_self_rx": 3, "cu_self_tx": 2, "tx_retries_pct": 14.5
            }]
        }]}),
    );
    let r_corr = run_rules(&corr, &rs, Some(NOW));
    let f_corr = r_corr
        .findings
        .iter()
        .find(|f| f.rule == "capacity.neighbor_cci_strong")
        .expect("corroborated neighbor CCI should fire");
    assert_eq!(f_corr.severity, Severity::Warn);
    assert!(
        f_corr.falsifier.contains("move this radio"),
        "wired AP falsifier should direct moving this radio: {}",
        f_corr.falsifier
    );

    // 2b. Wireless mesh child AP (`uplink.type == "wireless"`, `uplink.channel == 36` on `na`,
    //     plus independent `ng` radio on ch 6):
    //     - Backhaul radio (`na` ch 36) falsifier MUST direct moving the wired mesh parent's radio!
    //     - Independent client radio (`ng` ch 6) falsifier keeps direct radio move wording!
    let mut mesh_cci = Map::new();
    mesh_cci.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": ap1,
            "name": "ac-mesh",
            "uplink": {"type": "wireless", "channel": 36},
            "radio_table_stats": [
                {"name": "wifi1", "radio": "na", "channel": 36, "bw": 40, "cu_total": 15, "cu_self_rx": 3, "cu_self_tx": 2, "tx_retries_pct": 14.5},
                {"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20, "cu_total": 20, "cu_self_rx": 5, "cu_self_tx": 3, "tx_retries_pct": 15.0}
            ]
        }]}),
    );
    mesh_cci.insert(
        "stat_rogueap".to_string(),
        json!({"data": [
            {"ap_mac": ap1, "bssid": "02:00:00:00:ee:01", "essid": "nb-5g", "radio": "na", "channel": 36, "bw": 40, "signal": -65, "last_seen": now_s - 10},
            {"ap_mac": ap1, "bssid": "02:00:00:00:ee:02", "essid": "nb-2g", "radio": "ng", "channel": 6, "bw": 20, "signal": -60, "last_seen": now_s - 10}
        ]}),
    );
    let r_mesh_cci = run_rules(&mesh_cci, &rs, Some(NOW));
    let f_backhaul = r_mesh_cci
        .findings
        .iter()
        .find(|f| {
            f.rule == "capacity.neighbor_cci_strong"
                && matches!(&f.subject, uniscope::check::Subject::Radio { band: Some(b), .. } if b == "na")
        })
        .expect("mesh backhaul radio CCI should fire");
    assert!(
        f_backhaul.falsifier.contains("upstream mesh parent")
            && !f_backhaul.falsifier.contains("clear channels"),
        "mesh backhaul radio falsifier contradicted channel_auto or claimed clear channels: {}",
        f_backhaul.falsifier
    );
    let f_access = r_mesh_cci
        .findings
        .iter()
        .find(|f| {
            f.rule == "capacity.neighbor_cci_strong"
                && matches!(&f.subject, uniscope::check::Subject::Radio { band: Some(b), .. } if b == "ng")
        })
        .expect("mesh access 2.4 GHz radio CCI should fire");
    assert!(
        f_access.falsifier.starts_with("move this radio"),
        "non-backhaul 2.4 GHz radio on mesh AP should still move independently: {}",
        f_access.falsifier
    );

    // 2c. Ambiguous channel number across bands (`ng` ch 5 + `6e` ch 5 with
    //     `uplink.channel == 5`) AND a sibling radio with missing operating
    //     channel (`ng` ch 5 + `6e` stats missing) MUST both use conditional
    //     wording rather than asserting which radio carries the wireless uplink!
    let mut ambig_cci = Map::new();
    ambig_cci.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": ap1,
                "name": "u7-mesh",
                "uplink": {"type": "wireless", "channel": 5},
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "channel": 5, "bw": 20, "cu_total": 20, "cu_self_rx": 5, "cu_self_tx": 3, "tx_retries_pct": 15.0},
                    {"name": "wifi2", "radio": "6e", "channel": 5, "bw": 80, "cu_total": 20, "cu_self_rx": 5, "cu_self_tx": 3, "tx_retries_pct": 15.0}
                ]
            },
            {
                "mac": ap2,
                "name": "u7-partial",
                "uplink": {"type": "wireless", "channel": 5},
                "radio_table": [
                    {"name": "wifi0", "radio": "ng", "channel": "auto"},
                    {"name": "wifi2", "radio": "6e", "channel": "auto"}
                ],
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "channel": 5, "bw": 20, "cu_total": 20, "cu_self_rx": 5, "cu_self_tx": 3, "tx_retries_pct": 15.0}
                ]
            }
        ]}),
    );
    ambig_cci.insert(
        "stat_rogueap".to_string(),
        json!({"data": [
            {"ap_mac": ap1, "bssid": "02:00:00:00:ee:03", "essid": "nb-2g5", "radio": "ng", "channel": 5, "bw": 20, "signal": -60, "last_seen": now_s - 10},
            {"ap_mac": ap1, "bssid": "02:00:00:00:ee:04", "essid": "nb-6e5", "radio": "6e", "channel": 5, "bw": 80, "signal": -60, "last_seen": now_s - 10},
            {"ap_mac": ap2, "bssid": "02:00:00:00:ee:05", "essid": "nb-2g5b", "radio": "ng", "channel": 5, "bw": 20, "signal": -60, "last_seen": now_s - 10}
        ]}),
    );
    let r_ambig = run_rules(&ambig_cci, &rs, Some(NOW));
    for (mac, band) in [(ap1, "ng"), (ap1, "6e"), (ap2, "ng")] {
        let f = r_ambig
            .findings
            .iter()
            .find(|f| {
                f.rule == "capacity.neighbor_cci_strong"
                    && matches!(
                        &f.subject,
                        uniscope::check::Subject::Radio { device_mac, band: Some(b), .. }
                            if device_mac == mac && b == band
                    )
            })
            .expect("ambiguous ch 5 CCI finding should fire");
        assert!(
            f.falsifier
                .starts_with("if this radio carries the device's wireless mesh uplink"),
            "ambiguous ch 5 on {mac}/{band} must use conditional mesh wording, got: {}",
            f.falsifier
        );
    }

    // 3. Empty stat_rogueap (0 rows) -> Indeterminate (Rule 3a: empty is not clean).
    let mut empty_rogue = corr.clone();
    empty_rogue.insert("stat_rogueap".to_string(), json!({"data": []}));
    let r_empty = run_rules(&empty_rogue, &rs, Some(NOW));
    assert!(
        !r_empty
            .rules_evaluated
            .contains("capacity.neighbor_cci_strong")
    );
    assert!(
        r_empty
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.neighbor_cci_strong")
    );
}

#[test]
fn a_radio_without_a_band_is_reported_not_placed_by_its_channel_number() {
    let rs = Ruleset::embedded().unwrap();
    let devices = |band_of_b: Option<&str>| {
        let mut radio_b = json!({"name": "wifi0", "channel": 1, "bw": 20});
        if let Some(band) = band_of_b {
            radio_b["radio"] = json!(band);
        }
        let mut snap = Map::new();
        snap.insert(
            "stat_device".to_string(),
            json!({"data": [
                {
                    "mac": "02:00:00:00:f7:01", "name": "ap-a", "uplink": {"type": "wire"},
                    "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20}]
                },
                {
                    "mac": "02:00:00:00:f7:02", "name": "ap-b", "uplink": {"type": "wire"},
                    "radio_table_stats": [radio_b]
                },
                {
                    "mac": "02:00:00:00:f7:03", "name": "ap-c", "uplink": {"type": "wire"},
                    "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 11, "bw": 20}]
                }
            ]}),
        );
        // Every access point reports a sighting, so the radio's missing band
        // is the only thing these rules could have to say.
        snap.insert(
            "stat_rogueap".to_string(),
            json!({"data": [
                {
                    "ap_mac": "02:00:00:00:f7:02", "bssid": "aa:11:22:33:44:77", "essid": "Next",
                    "radio": "ng", "channel": 1, "bw": 20, "signal": -60, "age": 30
                },
                {
                    "ap_mac": "02:00:00:00:f7:01", "bssid": "aa:11:22:33:44:78", "essid": "Far",
                    "radio": "ng", "channel": 6, "bw": 20, "signal": -90, "age": 30
                },
                {
                    "ap_mac": "02:00:00:00:f7:03", "bssid": "aa:11:22:33:44:78", "essid": "Far",
                    "radio": "ng", "channel": 6, "bw": 20, "signal": -90, "age": 30
                }
            ]}),
        );
        snap
    };
    const RULES: [&str; 2] = [
        "capacity.own_site_channel_overlap",
        "capacity.neighbor_cci_strong",
    ];

    // Channel 1 exists at 2.4 GHz and at 6 GHz. ap-b reports it with no band.
    let r = run_rules(&devices(None), &rs, Some(NOW));
    for rule in RULES {
        assert!(
            !r.findings.iter().any(|f| f.rule == rule),
            "{rule} placed a radio whose band it was never told: {:#?}",
            r.findings
        );
        let unknown: Vec<_> = r
            .indeterminate
            .iter()
            .filter(|i| i.rule == rule && i.reason.contains("no band"))
            .collect();
        assert_eq!(unknown.len(), 1, "{rule}: {:#?}", r.indeterminate);
        let subject = serde_json::to_value(&unknown[0].subject).unwrap();
        assert_eq!(subject["device_mac"], "02:00:00:00:f7:02", "{subject}");
        assert!(r.rules_evaluated.contains(rule), "{rule} still ran");
    }

    // Control: the same radio naming its band is compared, and overlaps.
    let named = run_rules(&devices(Some("ng")), &rs, Some(NOW));
    for rule in RULES {
        assert!(named.findings.iter().any(|f| f.rule == rule), "{rule}");
        assert!(
            !named.indeterminate.iter().any(|i| i.rule == rule),
            "{rule}: {:#?}",
            named.indeterminate
        );
    }

    // A band this tool has no channel plan for is unknown too, not 5 GHz.
    let odd = run_rules(&devices(Some("60g")), &rs, Some(NOW));
    for rule in RULES {
        assert!(!odd.findings.iter().any(|f| f.rule == rule), "{rule}");
        assert!(
            odd.indeterminate
                .iter()
                .any(|i| i.rule == rule && i.reason.contains("\"60g\"")),
            "{rule}: {:#?}",
            odd.indeterminate
        );
    }
}

const OVERLAP_RULES: [&str; 2] = [
    "capacity.own_site_channel_overlap",
    "capacity.neighbor_cci_strong",
];

fn ap_device(mac: &str, name: &str, stats: Value) -> Value {
    json!({
        "mac": mac, "name": name, "uplink": {"type": "wire"},
        "radio_table": [{"name": "wifi0", "radio": "ng"}],
        "radio_table_stats": stats
    })
}

fn overlap_snapshot(devices: Value, neighbors: Value) -> Map<String, Value> {
    let mut snap = Map::new();
    snap.insert("stat_device".to_string(), json!({ "data": devices }));
    snap.insert("stat_rogueap".to_string(), json!({ "data": neighbors }));
    snap
}

#[test]
fn own_site_overlap_compares_access_points_and_one_is_not_enough() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.own_site_channel_overlap";
    // Two radios with known channels, both on the same access point. The
    // rule compares different access points, so there is nothing to compare.
    let one_ap = overlap_snapshot(
        json!([{
            "mac": "02:00:00:00:f9:01", "name": "ap-a", "uplink": {"type": "wire"},
            "radio_table_stats": [
                {"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20},
                {"name": "wifi1", "radio": "na", "channel": 36, "bw": 80}
            ]
        }]),
        json!([]),
    );
    let r = run_rules(&one_ap, &rs, Some(NOW));
    assert!(!r.rules_evaluated.contains(rule), "nothing was compared");
    let notes: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == rule)
        .map(|i| i.reason.as_str())
        .collect();
    assert_eq!(notes.len(), 1, "{notes:#?}");
    assert!(
        notes[0].contains("2 radio(s) on 1 access point(s)"),
        "{notes:#?}"
    );

    // Control: the same two radios on two access points are compared.
    let two_aps = overlap_snapshot(
        json!([
            ap_device(
                "02:00:00:00:f9:01",
                "ap-a",
                json!([{"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20}])
            ),
            ap_device(
                "02:00:00:00:f9:02",
                "ap-b",
                json!([{"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20}])
            )
        ]),
        json!([]),
    );
    let r = run_rules(&two_aps, &rs, Some(NOW));
    assert!(r.rules_evaluated.contains(rule));
    assert!(r.findings.iter().any(|f| f.rule == rule));
}

#[test]
fn a_radio_with_no_operating_channel_is_reported_not_skipped() {
    let rs = Ruleset::embedded().unwrap();
    let third = "02:00:00:00:fa:03";
    let run = |third_stats: Value| {
        let snap = overlap_snapshot(
            json!([
                ap_device(
                    "02:00:00:00:fa:01",
                    "ap-a",
                    json!([{"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20}])
                ),
                ap_device(
                    "02:00:00:00:fa:02",
                    "ap-b",
                    json!([{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}])
                ),
                ap_device(third, "ap-c", third_stats)
            ]),
            // Every access point reports a sighting, so the only thing
            // missing below is the third radio's own operating data.
            json!([
                {"ap_mac": "02:00:00:00:fa:01", "radio": "ng", "channel": 11, "bw": 20, "signal": -90, "age": 5},
                {"ap_mac": "02:00:00:00:fa:02", "radio": "ng", "channel": 11, "bw": 20, "signal": -90, "age": 5},
                {"ap_mac": third, "radio": "ng", "channel": 11, "bw": 20, "signal": -90, "age": 5}
            ]),
        );
        run_rules(&snap, &rs, Some(NOW))
    };
    let about_third = |r: &uniscope::check::CheckReport, rule: &str| -> Vec<String> {
        r.indeterminate
            .iter()
            .filter(|i| {
                i.rule == rule && serde_json::to_value(&i.subject).unwrap()["device_mac"] == third
            })
            .map(|i| i.reason.clone())
            .collect()
    };

    for (label, stats) in [
        ("no stats row for the radio", json!([])),
        (
            "no channel",
            json!([{"name": "wifi0", "radio": "ng", "bw": 20}]),
        ),
        (
            "no width",
            json!([{"name": "wifi0", "radio": "ng", "channel": 1}]),
        ),
        (
            "channel 0",
            json!([{"name": "wifi0", "radio": "ng", "channel": 0, "bw": 20}]),
        ),
    ] {
        let r = run(stats);
        for rule in OVERLAP_RULES {
            let notes = about_third(&r, rule);
            assert_eq!(notes.len(), 1, "{label}, {rule}: {:#?}", r.indeterminate);
            assert!(
                notes[0].contains("no operating channel and width"),
                "{label}, {rule}: {notes:#?}"
            );
            // The other two radios were still compared.
            assert!(r.rules_evaluated.contains(rule), "{label}, {rule}");
        }
    }

    // Control: with its channel and width reported, nothing is said about it.
    let r = run(json!([{"name": "wifi0", "radio": "ng", "channel": 11, "bw": 20}]));
    for rule in OVERLAP_RULES {
        assert_eq!(about_third(&r, rule), Vec::<String>::new(), "{rule}");
    }
}

#[test]
fn an_access_point_that_reports_no_sightings_is_not_called_clear() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let (ap_a, ap_b) = ("02:00:00:00:fb:01", "02:00:00:00:fb:02");
    let run = |neighbors: Value| {
        let snap = overlap_snapshot(
            json!([
                ap_device(
                    ap_a,
                    "ap-a",
                    json!([{"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20}])
                ),
                ap_device(
                    ap_b,
                    "ap-b",
                    json!([{"name": "wifi0", "radio": "ng", "channel": 11, "bw": 20}])
                )
            ]),
            neighbors,
        );
        run_rules(&snap, &rs, Some(NOW))
    };
    let unobserved = |r: &uniscope::check::CheckReport| -> Vec<String> {
        r.indeterminate
            .iter()
            .filter(|i| i.rule == rule && i.reason.contains("reported no sighting"))
            .map(|i| serde_json::to_value(&i.subject).unwrap()["device_mac"].to_string())
            .collect()
    };
    let weak = |ap: &str, band: &str, channel: u32| json!({"ap_mac": ap, "radio": band, "channel": channel, "bw": 20, "signal": -90, "age": 5});

    // Only ap-a reports anything. ap-b's silence is not a clear channel.
    let r = run(json!([weak(ap_a, "ng", 6)]));
    assert_eq!(unobserved(&r), vec![format!("\"{ap_b}\"")]);
    assert!(r.rules_evaluated.contains(rule));

    // Sightings on another band say nothing about this one.
    let r = run(json!([weak(ap_a, "ng", 6), weak(ap_b, "na", 36)]));
    assert_eq!(unobserved(&r), vec![format!("\"{ap_b}\"")]);

    // Control: one sighting on its own band, however weak, and it has
    // demonstrably scanned.
    let r = run(json!([weak(ap_a, "ng", 6), weak(ap_b, "ng", 6)]));
    assert_eq!(unobserved(&r), Vec::<String>::new());
}

#[test]
fn strong_sightings_that_cannot_be_assessed_are_reported_even_with_no_finding() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let ap = "02:00:00:00:fc:01";
    let run = |neighbors: Value| {
        let snap = overlap_snapshot(
            json!([ap_device(
                ap,
                "ap-1",
                json!([{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}])
            )]),
            neighbors,
        );
        run_rules(&snap, &rs, Some(NOW))
    };
    let notes = |r: &uniscope::check::CheckReport| -> Vec<String> {
        r.indeterminate
            .iter()
            .filter(|i| i.rule == rule)
            .map(|i| i.reason.clone())
            .collect()
    };
    let now_s = NOW / 1_000;
    let row = |extra: Value| {
        let mut row = json!({"ap_mac": ap, "radio": "ng", "last_seen": now_s - 20});
        for (k, v) in extra.as_object().unwrap() {
            row[k] = v.clone();
        }
        row
    };

    for (label, neighbor, expected) in [
        (
            "strong, no width",
            row(json!({"channel": 6, "signal": -55})),
            "1 with no channel width",
        ),
        (
            "strong, no channel",
            row(json!({"bw": 20, "signal": -55})),
            "1 that could not be placed",
        ),
        (
            "no signal reading",
            row(json!({"channel": 6, "bw": 20})),
            "1 with no signal reading",
        ),
    ] {
        let r = run(json!([neighbor]));
        assert!(!r.findings.iter().any(|f| f.rule == rule), "{label}");
        let notes = notes(&r);
        assert_eq!(notes.len(), 1, "{label}: {notes:#?}");
        assert!(notes[0].contains(expected), "{label}: {notes:#?}");
    }

    // Controls. A weak sighting with no width is below the threshold whatever
    // its width, so there is nothing to report; and a sighting named as
    // another band is not this radio's.
    let r = run(json!([row(json!({"channel": 6, "signal": -90}))]));
    assert_eq!(notes(&r), Vec::<String>::new());
    let mut other_band = row(json!({"channel": 36, "signal": -55}));
    other_band["radio"] = json!("na");
    let r = run(json!([
        row(json!({"channel": 1, "bw": 20, "signal": -90})),
        other_band
    ]));
    assert_eq!(notes(&r), Vec::<String>::new());

    // The counts in a finding describe strong sightings on this band only: a
    // stale weak one and a stale one on another band are not among them.
    let mut stale_other_band = row(json!({"channel": 36, "bw": 20, "signal": -50}));
    stale_other_band["radio"] = json!("na");
    stale_other_band["last_seen"] = json!(now_s - 900);
    let mut stale_weak = row(json!({"channel": 6, "bw": 20, "signal": -90}));
    stale_weak["last_seen"] = json!(now_s - 900);
    let mut stale_strong = row(json!({"channel": 6, "bw": 20, "signal": -50}));
    stale_strong["last_seen"] = json!(now_s - 900);
    let r = run(json!([
        row(json!({"channel": 6, "bw": 20, "signal": -55})),
        stale_other_band,
        stale_weak,
        stale_strong
    ]));
    let finding = r.findings.iter().find(|f| f.rule == rule).expect("finding");
    let evidence = serde_json::to_string(&finding).unwrap();
    assert!(evidence.contains("1 stale"), "{evidence}");
}

#[test]
fn a_sighting_with_no_band_does_not_vouch_for_a_band_it_is_not_in() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let ap = "02:00:00:00:fd:01";
    let run = |neighbors: Value| {
        let snap = overlap_snapshot(
            json!([{
                "mac": ap, "name": "ap-1", "uplink": {"type": "wire"},
                "radio_table_stats": [
                    {"name": "wifi0", "radio": "ng", "channel": 1, "bw": 20},
                    {"name": "wifi2", "radio": "6e", "channel": 5, "bw": 20}
                ]
            }]),
            neighbors,
        );
        run_rules(&snap, &rs, Some(NOW))
    };
    // Which of this AP's radios were told "no sighting on your band".
    let unobserved = |r: &uniscope::check::CheckReport| -> Vec<String> {
        let mut bands: Vec<String> = r
            .indeterminate
            .iter()
            .filter(|i| i.rule == rule && i.reason.contains("reported no sighting on"))
            .map(|i| serde_json::to_value(&i.subject).unwrap()["band"].to_string())
            .collect();
        bands.sort();
        bands
    };

    // No band named, but 2437 MHz is in 2.4 GHz and nowhere else: it shows
    // the AP scanned 2.4 GHz, and says nothing about 6 GHz.
    let r = run(json!([
        {"ap_mac": ap, "channel": 6, "bw": 20, "center_freq": 2437, "signal": -90, "age": 5}
    ]));
    assert_eq!(unobserved(&r), vec!["\"6e\""], "{:#?}", r.indeterminate);

    // No band and no centre frequency: it cannot vouch for either band.
    let r = run(json!([{"ap_mac": ap, "channel": 6, "bw": 20, "signal": -90, "age": 5}]));
    assert_eq!(
        unobserved(&r),
        vec!["\"6e\"", "\"ng\""],
        "{:#?}",
        r.indeterminate
    );
    assert!(
        r.indeterminate.iter().any(|i| i.rule == rule
            && i.reason
                .contains("1 sighting(s) it did report have a band that cannot be told")),
        "{:#?}",
        r.indeterminate
    );
    // With every radio unobserved, the rule compared nothing. Each radio has
    // its own entry; there is no second, site-wide one blaming the radios.
    assert!(!r.rules_evaluated.contains(rule));
    assert_eq!(
        r.indeterminate.iter().filter(|i| i.rule == rule).count(),
        2,
        "{:#?}",
        r.indeterminate
    );

    // Control: the same sighting naming its band leaves only 6 GHz unobserved.
    let r = run(json!([
        {"ap_mac": ap, "radio": "ng", "channel": 6, "bw": 20, "signal": -90, "age": 5}
    ]));
    assert_eq!(unobserved(&r), vec!["\"6e\""]);
    assert!(r.rules_evaluated.contains(rule));
}

#[test]
fn an_old_sighting_on_this_channel_is_reported_when_nothing_current_overlaps() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let ap = "02:00:00:00:fe:01";
    let now_s = NOW / 1_000;
    let run = |channel: u32, seen_ago: u64| {
        let snap = overlap_snapshot(
            json!([ap_device(
                ap,
                "ap-1",
                json!([{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}])
            )]),
            json!([{"ap_mac": ap, "radio": "ng", "channel": channel, "bw": 20, "signal": -50, "age": 12, "last_seen": now_s - seen_ago}]),
        );
        let r = run_rules(&snap, &rs, Some(NOW));
        (
            r.findings.iter().filter(|f| f.rule == rule).count(),
            r.indeterminate
                .iter()
                .filter(|i| i.rule == rule)
                .map(|i| i.reason.clone())
                .collect::<Vec<_>>(),
        )
    };

    // Strong, on this very channel, last heard 301 seconds ago (even with
    // vendor `age: 12`). Too old to call current, and not something to pass
    // over either.
    let (findings, notes) = run(6, 301);
    assert_eq!(findings, 0);
    assert_eq!(notes.len(), 1, "{notes:#?}");
    assert!(
        notes[0].contains("1 that overlapped this channel when last heard"),
        "{notes:#?}"
    );

    // Controls: the same sighting when fresh is a finding; an old one on a
    // channel that does not overlap says nothing about this one.
    assert_eq!(run(6, 300), (1, Vec::new()));
    assert_eq!(run(11, 301), (0, Vec::new()));

    // An old strong sighting that cannot be placed at all (no width here)
    // may have overlapped or not. That is unknown, and is said.
    let snap = overlap_snapshot(
        json!([ap_device(
            ap,
            "ap-1",
            json!([{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}])
        )]),
        json!([{"ap_mac": ap, "radio": "ng", "channel": 6, "signal": -50, "age": 12, "last_seen": now_s - 301}]),
    );
    let r = run_rules(&snap, &rs, Some(NOW));
    let notes: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == rule)
        .map(|i| i.reason.as_str())
        .collect();
    assert_eq!(notes.len(), 1, "{notes:#?}");
    assert!(
        notes[0].contains(
            "1 last heard more than 300s ago that could not be placed, so whether they \
             overlapped was not assessed — no comparable sighting overlaps ng ch 6 @ 20 MHz; \
             whether these do was not assessed"
        ),
        "{notes:#?}"
    );
}

#[test]
fn neighbor_cci_strong_uses_last_seen_not_frozen_vendor_age_and_keeps_off_channel_candidates() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let ap = "02:00:00:00:fe:55";
    let now_s = NOW / 1_000;
    let dev = || {
        json!([ap_device(
            ap,
            "ap-1",
            json!([{
                "name": "wifi1", "radio": "na", "channel": 36, "bw": 40,
                "cu_total": 55, "cu_self_rx": 5, "cu_self_tx": 5, "tx_retries_pct": 15.0
            }])
        )])
    };

    // 1. Issue #5 repro: frozen vendor `age: 15` with `last_seen` 1 hour ago
    //    must be treated as stale (no Warn/Info finding), NOT "verified fresh".
    let stale_with_small_age = overlap_snapshot(
        dev(),
        json!([{
            "ap_mac": ap, "bssid": "aa:11:22:33:44:91", "essid": "SoftAP-Off",
            "radio": "na", "channel": 36, "bw": 40, "signal": -58,
            "age": 15, "last_seen": now_s - 3_600
        }]),
    );
    let r = run_rules(&stale_with_small_age, &rs, Some(NOW));
    assert!(
        !r.findings.iter().any(|f| f.rule == rule),
        "{:#?}",
        r.findings
    );
    assert!(
        r.indeterminate
            .iter()
            .any(|i| i.rule == rule && i.reason.contains("more than 300s ago")),
        "{:#?}",
        r.indeterminate
    );

    // 2. Live 11.1.61 older-row shape: `age` omitted, only `last_seen` present
    //    (1 hour old) -> must also be excluded as stale, NOT `age unknown`.
    let stale_without_age = overlap_snapshot(
        dev(),
        json!([{
            "ap_mac": ap, "bssid": "aa:11:22:33:44:92", "essid": "OldNoAge",
            "radio": "na", "channel": 36, "bw": 40, "signal": -58,
            "last_seen": now_s - 3_600
        }]),
    );
    let r2 = run_rules(&stale_without_age, &rs, Some(NOW));
    assert!(
        !r2.findings.iter().any(|f| f.rule == rule),
        "{:#?}",
        r2.findings
    );

    // 3. Clockless snapshot and behind-clock skew (>5s) must report `age unknown`,
    //    never clamp to `0s` / `verified fresh` (I6a / Rule 3).
    let fresh_row = overlap_snapshot(
        dev(),
        json!([{
            "ap_mac": ap, "bssid": "aa:11:22:33:44:93", "essid": "LiveNeighbor",
            "radio": "na", "channel": 36, "bw": 40, "signal": -60,
            "age": 5, "last_seen": now_s - 20
        }]),
    );
    let r_clockless = run_rules(&fresh_row, &rs, None);
    let f_clockless = r_clockless
        .findings
        .iter()
        .find(|f| f.rule == rule)
        .expect("clockless sighting still evaluates with unknown age");
    assert!(
        f_clockless
            .summary
            .contains("0 verified fresh, 1 age unknown"),
        "{}",
        f_clockless.summary
    );

    let skewed_row = overlap_snapshot(
        dev(),
        json!([{
            "ap_mac": ap, "bssid": "aa:11:22:33:44:94", "essid": "Skewed",
            "radio": "na", "channel": 36, "bw": 40, "signal": -60,
            "last_seen": now_s + 60
        }]),
    );
    let r_skewed = run_rules(&skewed_row, &rs, Some(NOW));
    let f_skewed = r_skewed
        .findings
        .iter()
        .find(|f| f.rule == rule)
        .expect("skewed sighting falls back to age unknown");
    assert!(
        f_skewed.summary.contains("0 verified fresh, 1 age unknown"),
        "{}",
        f_skewed.summary
    );

    // Small NTP forward jitter (3s <= 5s) still counts as verified fresh.
    let ntp_jitter_row = overlap_snapshot(
        dev(),
        json!([{
            "ap_mac": ap, "bssid": "aa:11:22:33:44:95", "essid": "NtpJitter",
            "radio": "na", "channel": 36, "bw": 40, "signal": -60,
            "last_seen": now_s + 3
        }]),
    );
    let r_ntp = run_rules(&ntp_jitter_row, &rs, Some(NOW));
    let f_ntp = r_ntp
        .findings
        .iter()
        .find(|f| f.rule == rule)
        .expect("small NTP jitter should verify fresh");
    assert!(
        f_ntp.summary.contains("1 verified fresh, 0 age unknown"),
        "{}",
        f_ntp.summary
    );

    // 4. Off-channel background-scan cadence protection: a strong neighbor on
    //    candidate ch149@40 last heard 58 minutes ago (3,500s > 300s) MUST still
    //    disqualify ch149 from "channels with no strong overlapping sighting".
    let off_channel_sweep = overlap_snapshot(
        dev(),
        json!([
            {
                "ap_mac": ap, "bssid": "aa:11:22:33:44:96", "essid": "ActiveOn36",
                "radio": "na", "channel": 36, "bw": 40, "signal": -60,
                "age": 10, "last_seen": now_s - 25
            },
            {
                "ap_mac": ap, "bssid": "aa:11:22:33:44:97", "essid": "HourlySweepOn149",
                "radio": "na", "channel": 149, "bw": 40, "signal": -58,
                "age": 14, "last_seen": now_s - 3_500
            }
        ]),
    );
    let r_off = run_rules(&off_channel_sweep, &rs, Some(NOW));
    let f_off = r_off
        .findings
        .iter()
        .find(|f| f.rule == rule)
        .expect("active neighbor on ch36 must fire");
    let cand_ev = f_off
        .evidence()
        .iter()
        .find(|e| e.name == "channels with no strong overlapping sighting in this scan")
        .expect("candidate evidence");
    let unobserved_prefix = cand_ev
        .value
        .split(" of the candidates")
        .next()
        .unwrap_or(&cand_ev.value);
    assert!(
        !unobserved_prefix.contains("149"),
        "58m-old strong off-channel sweep on ch149 was falsely recommended as unoccupied: {}",
        cand_ev.value
    );
    assert!(
        unobserved_prefix.contains("157"),
        "control: genuinely unseen ch157 should remain a candidate: {}",
        cand_ev.value
    );
}

#[test]
fn a_sighting_whose_band_cannot_be_told_is_never_described_as_on_this_band() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let ap = "02:00:00:00:fe:02";
    let device = || {
        json!([ap_device(
            ap,
            "ap-1",
            json!([{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}])
        )])
    };

    // A finding from one fresh sighting on the band, beside an old strong
    // one that names no band: the count it lands in must not claim a band.
    let now_s = NOW / 1_000;
    let snap = overlap_snapshot(
        device(),
        json!([
            {"ap_mac": ap, "radio": "ng", "channel": 6, "bw": 20, "signal": -55, "last_seen": now_s - 5},
            {"ap_mac": ap, "channel": 6, "bw": 20, "signal": -50, "last_seen": now_s - 900}
        ]),
    );
    let r = run_rules(&snap, &rs, Some(NOW));
    let finding = r.findings.iter().find(|f| f.rule == rule).expect("finding");
    let counts = finding
        .evidence()
        .iter()
        .find(|e| e.name == "strong overlapping neighbors")
        .expect("counts evidence")
        .value
        .clone();
    assert!(
        counts.contains("on this band or on no band that could be told,")
            && counts.contains("1 stale"),
        "{counts}"
    );

    // A band this tool does not know and a centre frequency outside every
    // band it does: both fields are present, so the note must not say they
    // are missing.
    let snap = overlap_snapshot(
        device(),
        json!([{
            "ap_mac": ap, "radio": "unknown-band", "center_freq": 9999,
            "channel": 6, "bw": 20, "signal": -50, "age": 5
        }]),
    );
    let r = run_rules(&snap, &rs, Some(NOW));
    let notes: Vec<_> = r
        .indeterminate
        .iter()
        .filter(|i| i.rule == rule)
        .map(|i| i.reason.as_str())
        .collect();
    assert_eq!(notes.len(), 1, "{notes:#?}");
    assert!(
        notes[0].contains("1 sighting(s) it did report have a band that cannot be told"),
        "{notes:#?}"
    );
    assert!(!notes[0].contains("no centre frequency"), "{notes:#?}");
}

#[test]
fn candidate_channels_that_cannot_be_placed_are_not_reported_as_compared() {
    let rs = Ruleset::embedded().unwrap();
    let rule = "capacity.neighbor_cci_strong";
    let ap = "02:00:00:00:ff:01";
    let snap = overlap_snapshot(
        json!([{
            "mac": ap, "name": "ap-1", "uplink": {"type": "wire"},
            "radio_table_stats": [{"name": "wifi2", "radio": "6e", "channel": 5, "bw": 320}]
        }]),
        json!([
            {"ap_mac": ap, "radio": "6e", "channel": 5, "bw": 20, "signal": -50, "age": 5},
            {"ap_mac": ap, "radio": "6e", "channel": 213, "bw": 20, "signal": -50, "age": 5}
        ]),
    );
    let r = run_rules(&snap, &rs, Some(NOW));
    let finding = r.findings.iter().find(|f| f.rule == rule).expect("finding");
    let value = finding
        .evidence()
        .iter()
        .find(|e| e.name == "channels with no strong overlapping sighting in this scan")
        .expect("candidate evidence")
        .value
        .clone();
    // At 320 MHz only 5, 21, 197 and 213 have a single placement. Each of
    // those overlaps one of the two sightings. Channel 101 has two possible
    // placements, neither of which overlaps either sighting: it was never
    // compared, and must not be among the channels said to be occupied.
    assert!(
        value.starts_with("none of [5, 21, 197, 213] at 320 MHz"),
        "{value}"
    );
    assert!(
        value.contains(
            "candidates [37, 53, 69, 85, 101, 117, 133, 149, 165, 181] have no single \
             placement at 320 MHz and were not compared"
        ),
        "{value}"
    );
    assert!(
        finding
            .falsifier
            .starts_with("this scan identified no candidate channel to move to")
            && !finding
                .falsifier
                .contains("no candidate channel on this band lacked"),
        "falsifier must not claim unplaced 320 MHz candidates had sightings: {}",
        finding.falsifier
    );
}

#[test]
fn a_neighbor_whose_channel_and_centre_disagree_is_counted_not_dropped() {
    let rs = Ruleset::embedded().unwrap();
    let ap = "02:00:00:00:f8:01";
    let snap = |neighbors: Value| {
        let mut snap = Map::new();
        snap.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": ap, "name": "ap-1",
                "radio_table_stats": [{"name": "wifi0", "radio": "ng", "channel": 6, "bw": 20}]
            }]}),
        );
        snap.insert("stat_rogueap".to_string(), json!({"data": neighbors}));
        snap
    };
    // Channel 6 with the centre of channel 11: one of the two is stale, and
    // nothing in the row says which.
    let contradictory = json!({
        "ap_mac": ap, "bssid": "aa:11:22:33:44:01", "essid": "Hopper",
        "radio": "ng", "channel": 6, "bw": 20, "center_freq": 2462, "signal": -55, "age": 20
    });
    let placeable = json!({
        "ap_mac": ap, "bssid": "aa:11:22:33:44:02", "essid": "Steady",
        "radio": "ng", "channel": 6, "bw": 20, "center_freq": 2437, "signal": -60, "age": 20
    });
    let of_rule = |r: &uniscope::check::CheckReport| {
        (
            r.findings
                .iter()
                .filter(|f| f.rule == "capacity.neighbor_cci_strong")
                .count(),
            r.indeterminate
                .iter()
                .filter(|i| i.rule == "capacity.neighbor_cci_strong")
                .map(|i| i.reason.clone())
                .collect::<Vec<_>>(),
        )
    };

    // Alone, it cannot be called an overlap, and must not vanish either.
    let r = run_rules(&snap(json!([contradictory.clone()])), &rs, Some(NOW));
    let (findings, unknown) = of_rule(&r);
    assert_eq!(findings, 0);
    assert_eq!(unknown.len(), 1, "{unknown:#?}");
    assert!(
        unknown[0].contains("1 that could not be placed"),
        "{unknown:#?}"
    );
    assert!(unknown[0].contains("not fitting together"), "{unknown:#?}");

    // Beside a sighting that can be placed, the finding says one was left out.
    let r = run_rules(
        &snap(json!([contradictory.clone(), placeable.clone()])),
        &rs,
        Some(NOW),
    );
    let (findings, unknown) = of_rule(&r);
    assert_eq!((findings, unknown.len()), (1, 0), "{unknown:#?}");
    let finding = r
        .findings
        .iter()
        .find(|f| f.rule == "capacity.neighbor_cci_strong")
        .unwrap();
    let evidence = serde_json::to_string(&finding).unwrap();
    assert!(
        evidence.contains("1 that could not be placed"),
        "{evidence}"
    );
    assert!(!evidence.contains("aa:11:22:33:44:01"), "{evidence}");

    // Controls: a placeable sighting alone leaves nothing unknown, and an
    // unplaceable one named as another band is not this radio's concern.
    let r = run_rules(&snap(json!([placeable])), &rs, Some(NOW));
    assert_eq!(of_rule(&r), (1, Vec::new()));
    let mut other_band = contradictory;
    other_band["radio"] = json!("na");
    // (A weak sighting on the radio's own band keeps "this access point
    // reported nothing on this band" out of the picture.)
    let weak = json!({
        "ap_mac": ap, "radio": "ng", "channel": 1, "bw": 20, "signal": -90, "age": 20
    });
    let r = run_rules(&snap(json!([other_band, weak])), &rs, Some(NOW));
    assert_eq!(of_rule(&r), (0, Vec::new()));
}

#[test]
fn dfs_radar_recurring_thresholds_grouping_and_missing_stream_indeterminate() {
    use std::collections::BTreeMap;
    use uniscope::check::{CheckReport, dfs_radar_recurring};
    use uniscope::events::{FilteredEventStream, StreamLine};

    let ap_mac = "02:00:00:00:f6:01";
    let mut names = BTreeMap::new();
    names.insert(ap_mac.to_string(), "loft-ap".to_string());

    // 1. None stream -> Indeterminate, not evaluated.
    let mut r_none = CheckReport::default();
    dfs_radar_recurring(&mut r_none, None, &names);
    assert!(
        !r_none
            .rules_evaluated
            .contains("governance.dfs_radar_recurring")
    );
    assert!(
        r_none
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.dfs_radar_recurring")
    );

    let radar_ev = |id: &str, ts_ms: u64, ch: &str| StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(NOW),
        id: id.to_string(),
        ts_ms,
        record: json!({
            "id": id,
            "timestamp": ts_ms,
            "key": "AP_DETECTED_RADAR_V2",
            "parameters": {
                "DEVICE": {"id": ap_mac},
                "CHANNEL": {"id": ch}
            }
        }),
    };

    // 2. 1 hit on ch 52 (quiet), 2 hits on ch 100 (Info), 3 hits on ch 116 (Warn).
    let stream = FilteredEventStream {
        events: vec![
            radar_ev("e1", NOW - 6 * HR, "52"),
            radar_ev("e2", NOW - 5 * HR, "100"),
            radar_ev("e3", NOW - 4 * HR, "100"),
            radar_ev("e4", NOW - 3 * HR, "116"),
            radar_ev("e5", NOW - 2 * HR, "116"),
            radar_ev("e6", NOW - HR, "116"),
        ],
        gaps: 1,
        anomalies: 0,
    };
    let mut r = CheckReport::default();
    dfs_radar_recurring(&mut r, Some(&stream), &names);
    assert!(r.rules_evaluated.contains("governance.dfs_radar_recurring"));
    assert_eq!(
        r.findings.len(),
        2,
        "expected Info (ch 100) + Warn (ch 116): {:#?}",
        r.findings
    );
    let ch100 = r
        .findings
        .iter()
        .find(|f| f.summary.contains("channel 100"))
        .expect("ch 100 finding");
    assert_eq!(ch100.severity, Severity::Info);
    assert_eq!(ch100.confidence, Confidence::High);
    assert!(ch100.falsifier.contains("UNII-1"));

    let ch116 = r
        .findings
        .iter()
        .find(|f| f.summary.contains("channel 116"))
        .expect("ch 116 finding");
    assert_eq!(ch116.severity, Severity::Warn);
    assert!(
        ch116
            .evidence()
            .iter()
            .any(|e| e.name == "stream retention gaps"),
        "gap count should appear in evidence when gaps > 0"
    );
}

#[test]
fn radio_tx_retry_sustained_info_low_cotemporal_dedupe_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let make_snap = |pct: Option<f64>| {
        let mut stats = json!({"name": "wifi1", "radio": "na", "channel": 36, "bw": 80});
        if let Some(p) = pct {
            stats["tx_retries_pct"] = json!(p);
        }
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{
                "mac": "02:00:00:00:f7:01",
                "name": "study-ap",
                "radio_table_stats": [stats]
            }]}),
        );
        m
    };

    // 1. 6 clocked snapshots with median 15.0% (>= 10%) -> strictly Info/Low.
    let high_snaps: Vec<Map<String, Value>> = [12.0, 14.0, 15.0, 15.0, 18.0, 20.0]
        .into_iter()
        .map(|p| make_snap(Some(p)))
        .collect();
    let high_inputs: Vec<_> = high_snaps
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r_high = uniscope::check::run_rules_over_log(&high_inputs, &rs);
    assert!(
        r_high
            .rules_evaluated
            .contains("capacity.radio_tx_retry_sustained")
    );
    let f = r_high
        .findings
        .iter()
        .find(|f| f.rule == "capacity.radio_tx_retry_sustained")
        .expect("sustained high radio tx_retries_pct should fire");
    assert_eq!(f.severity, Severity::Info, "must stay Info per I4/Rule 5");
    assert_eq!(f.confidence, Confidence::Low, "must stay Low per I4/Rule 5");
    assert!(f.summary.contains("Window::Unknown"));
    assert!(f.summary.contains("UniFi 11.x"));

    // 2. Co-temporal duplicates (6 artifacts across only 3 distinct timestamps) must NOT reach 6 samples.
    let dup_inputs: Vec<_> = high_snaps
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "dup",
            integrity_hash: None,
            collected_at_ms: Some(NOW + (i as u64 / 2) * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r_dup = uniscope::check::run_rules_over_log(&dup_inputs, &rs);
    assert!(
        !r_dup
            .findings
            .iter()
            .any(|f| f.rule == "capacity.radio_tx_retry_sustained"),
        "co-temporal duplicates/conflicts must not inflate sample count to 6"
    );
    assert!(
        r_dup
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.radio_tx_retry_sustained")
    );

    // 3. Fewer than 6 snapshots -> Indeterminate.
    let r_short = uniscope::check::run_rules_over_log(&high_inputs[..5], &rs);
    assert!(
        !r_short
            .rules_evaluated
            .contains("capacity.radio_tx_retry_sustained")
    );
    assert!(
        r_short
            .indeterminate
            .iter()
            .any(|i| i.rule == "capacity.radio_tx_retry_sustained")
    );
}

#[test]
fn wlan_roaming_assistant_active_fires_and_refuses_on_missing_or_disabled() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Missing rest_wlanconf -> Indeterminate, NOT in rules_evaluated.
    let r_missing = run_rules(&Map::new(), &rs, Some(NOW));
    assert!(
        !r_missing
            .rules_evaluated
            .contains("governance.wlan_roaming_assistant_active")
    );
    assert!(
        r_missing
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.wlan_roaming_assistant_active")
    );

    // 2. Only disabled SSIDs -> Indeterminate (0 enabled SSIDs), NOT in rules_evaluated.
    let mut disabled_only = Map::new();
    disabled_only.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{
            "_id": "w1",
            "name": "disabled-ssid",
            "enabled": false,
            "roaming_assistant_na_enabled": true,
            "roaming_assistant_na_rssi": -75
        }]}),
    );
    let r_dis = run_rules(&disabled_only, &rs, Some(NOW));
    assert!(
        !r_dis
            .rules_evaluated
            .contains("governance.wlan_roaming_assistant_active")
    );
    assert!(
        r_dis
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.wlan_roaming_assistant_active")
    );

    // 3. Active on 5 GHz and 6 GHz on an enabled SSID, disabled SSID ignored.
    let mut active = Map::new();
    active.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [
            {
                "_id": "w1",
                "name": "home-wifi",
                "enabled": true,
                "roaming_assistant_ng_enabled": false,
                "roaming_assistant_na_enabled": true,
                "roaming_assistant_na_rssi": -75,
                "roaming_assistant_6e_enabled": true
            },
            {
                "_id": "w2",
                "name": "off-wifi",
                "enabled": false,
                "roaming_assistant_ng_enabled": true,
                "roaming_assistant_ng_rssi": -70
            }
        ]}),
    );
    let r_act = run_rules(&active, &rs, Some(NOW));
    assert!(
        r_act
            .rules_evaluated
            .contains("governance.wlan_roaming_assistant_active")
    );
    let findings: Vec<_> = r_act
        .findings
        .iter()
        .filter(|f| f.rule == "governance.wlan_roaming_assistant_active")
        .collect();
    assert_eq!(
        findings.len(),
        2,
        "expected 5G + 6G findings: {findings:#?}"
    );
    assert!(findings.iter().all(|f| {
        f.sle == SleClass::Governance
            && f.severity == Severity::Info
            && f.confidence == Confidence::High
            && !f.falsifier.is_empty()
    }));
    assert!(
        findings
            .iter()
            .any(|f| f.summary.contains("-75 dBm") && f.summary.contains("5 GHz"))
    );
    assert!(
        findings
            .iter()
            .any(|f| f.summary.contains("unset") && f.summary.contains("6 GHz"))
    );

    // 4. Clean control: enabled SSID with all roaming assistants false -> evaluated, 0 findings.
    let mut clean = Map::new();
    clean.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{
            "_id": "w1",
            "name": "clean-wifi",
            "enabled": true,
            "roaming_assistant_ng_enabled": false,
            "roaming_assistant_na_enabled": false,
            "roaming_assistant_6e_enabled": false
        }]}),
    );
    let r_clean = run_rules(&clean, &rs, Some(NOW));
    assert!(
        r_clean
            .rules_evaluated
            .contains("governance.wlan_roaming_assistant_active")
    );
    assert!(
        !r_clean
            .findings
            .iter()
            .any(|f| f.rule == "governance.wlan_roaming_assistant_active")
    );

    // 5. Absent `enabled` field -> Indeterminate (never assumed enabled!) and NOT in rules_evaluated.
    let mut unknown_enabled = Map::new();
    unknown_enabled.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{
            "_id": "w-unk",
            "name": "unknown-enabled-wifi",
            "roaming_assistant_na_enabled": true,
            "roaming_assistant_na_rssi": -72
        }]}),
    );
    let r_unk = run_rules(&unknown_enabled, &rs, Some(NOW));
    assert!(
        !r_unk
            .rules_evaluated
            .contains("governance.wlan_roaming_assistant_active"),
        "0 SSIDs with enabled==true must not mark rule evaluated"
    );
    assert!(
        r_unk
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.wlan_roaming_assistant_active"
                && i.reason.contains("absent `enabled`")),
        "absent enabled state must emit Indeterminate: {:#?}",
        r_unk.indeterminate
    );
    assert!(
        !r_unk
            .findings
            .iter()
            .any(|f| f.rule == "governance.wlan_roaming_assistant_active"),
        "absent enabled state must not fire findings"
    );
}

#[test]
fn wlan_protocol_hygiene_covers_all_five_checks_and_clean_control() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Missing rest_wlanconf -> Indeterminate.
    let r_missing = run_rules(&Map::new(), &rs, Some(NOW));
    assert!(
        !r_missing
            .rules_evaluated
            .contains("governance.wlan_protocol_hygiene")
    );
    assert!(
        r_missing
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.wlan_protocol_hygiene")
    );

    // 2. All 5 checks triggered:
    //    (a) 4 enabled SSIDs on 2g -> SSID count bloat (Info)
    //    (b) legacy 802.11b rates on s1 (minrate_ng_enabled=false) and s2 (minrate=2000) -> Info
    //    (c) dtim_ng=1 on s1 -> Info
    //    (d) 802.11r without 802.11k on s2 -> Info
    //    (e) PMF required on WPA2-only on s3 -> Warn
    let mut messy = Map::new();
    messy.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [
            {
                "_id": "s1",
                "name": "corp-1",
                "enabled": true,
                "wlan_bands": ["2g", "5g"],
                "minrate_ng_enabled": false,
                "dtim_ng": 1,
                "dtim_na": 3,
                "fast_roaming_enabled": false,
                "rrm_enabled": true,
                "pmf_mode": "optional",
                "wpa_mode": "wpa2",
                "wpa3_support": false
            },
            {
                "_id": "s2",
                "name": "corp-2",
                "enabled": true,
                "wlan_bands": ["2g", "5g"],
                "minrate_ng_enabled": true,
                "minrate_ng_data_rate_kbps": 2000,
                "dtim_ng": 3,
                "dtim_na": 3,
                "fast_roaming_enabled": true,
                "rrm_enabled": false,
                "pmf_mode": "disabled",
                "wpa_mode": "wpa2",
                "wpa3_support": false
            },
            {
                "_id": "s3",
                "name": "wpa2-pmf-req",
                "enabled": true,
                "wlan_bands": ["2g"],
                "minrate_ng_enabled": true,
                "minrate_ng_data_rate_kbps": 6000,
                "dtim_ng": 3,
                "pmf_mode": "required",
                "wpa_mode": "wpa2",
                "wpa3_support": false
            },
            {
                "_id": "s4",
                "name": "wpa3-pmf-ok",
                "enabled": true,
                "wlan_bands": ["2g"],
                "minrate_ng_enabled": true,
                "minrate_ng_data_rate_kbps": 12000,
                "dtim_ng": 3,
                "pmf_mode": "required",
                "wpa_mode": "wpa2",
                "wpa3_support": true
            }
        ]}),
    );
    let r_messy = run_rules(&messy, &rs, Some(NOW));
    assert!(
        r_messy
            .rules_evaluated
            .contains("governance.wlan_protocol_hygiene")
    );
    let hygiene: Vec<_> = r_messy
        .findings
        .iter()
        .filter(|f| f.rule == "governance.wlan_protocol_hygiene")
        .collect();

    // (a) SSID count bloat on 2g (4 SSIDs)
    assert!(
        hygiene
            .iter()
            .any(|f| f.severity == Severity::Info && f.summary.contains("4 enabled SSIDs")),
        "expected SSID count bloat finding: {hygiene:#?}"
    );
    // (b) Legacy 802.11b rates on both corp-1 (disabled) and corp-2 (2000 kbps)
    let legacy_hits = hygiene
        .iter()
        .filter(|f| f.summary.contains("802.11b"))
        .count();
    assert_eq!(
        legacy_hits, 2,
        "expected 2 legacy-rate findings: {hygiene:#?}"
    );
    // (c) DTIM = 1 on corp-1
    assert!(
        hygiene
            .iter()
            .any(|f| f.severity == Severity::Info && f.summary.contains("DTIM = 1")),
        "expected DTIM=1 finding: {hygiene:#?}"
    );
    // (d) 802.11r without 802.11k on corp-2
    assert!(
        hygiene
            .iter()
            .any(|f| f.severity == Severity::Info && f.summary.contains("802.11r")),
        "expected 802.11r-without-11k finding: {hygiene:#?}"
    );
    // (e) PMF required on WPA2-only fires Info (standing compatibility note) ONLY for s3
    //     (not s4 which has wpa3_support=true).
    let pmf_notes: Vec<_> = hygiene
        .iter()
        .filter(|f| f.summary.contains("Protected Management Frames"))
        .collect();
    assert_eq!(pmf_notes.len(), 1, "expected 1 PMF finding: {pmf_notes:#?}");
    assert_eq!(pmf_notes[0].severity, Severity::Info);
    assert!(pmf_notes[0].summary.contains("wpa2-pmf-req"));

    // 2b. Absent `enabled` emits Indeterminate (never assumed enabled); absent `wpa3_support`
    //     does NOT fire PMF check (requires explicit wpa3_support == false).
    let mut unk_wlan = Map::new();
    unk_wlan.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [
            {
                "_id": "u1",
                "name": "unknown-enabled",
                "wlan_bands": ["2g"],
                "dtim_ng": 1
            },
            {
                "_id": "u2",
                "name": "pmf-unknown-wpa3",
                "enabled": true,
                "wlan_bands": ["2g"],
                "minrate_ng_enabled": true,
                "minrate_ng_data_rate_kbps": 6000,
                "dtim_ng": 3,
                "pmf_mode": "required",
                "wpa_mode": "wpa2"
            }
        ]}),
    );
    let r_unk_hyg = run_rules(&unk_wlan, &rs, Some(NOW));
    assert!(
        r_unk_hyg
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.wlan_protocol_hygiene"
                && i.reason.contains("absent `enabled`")),
        "absent enabled must emit Indeterminate: {:#?}",
        r_unk_hyg.indeterminate
    );
    assert!(
        !r_unk_hyg
            .findings
            .iter()
            .any(|f| f.rule == "governance.wlan_protocol_hygiene"),
        "absent enabled and absent wpa3_support must not fire findings: {:#?}",
        r_unk_hyg.findings
    );

    // 3. Clean control: 2 well-configured SSIDs -> evaluated, 0 findings.
    let mut clean = Map::new();
    clean.insert(
        "rest_wlanconf".to_string(),
        json!({"data": [{
            "_id": "c1",
            "name": "clean-main",
            "enabled": true,
            "wlan_bands": ["2g", "5g"],
            "minrate_ng_enabled": true,
            "minrate_ng_data_rate_kbps": 6000,
            "dtim_ng": 3,
            "dtim_na": 3,
            "fast_roaming_enabled": true,
            "rrm_enabled": true,
            "pmf_mode": "optional",
            "wpa_mode": "wpa2",
            "wpa3_support": false
        }]}),
    );
    let r_clean = run_rules(&clean, &rs, Some(NOW));
    assert!(
        r_clean
            .rules_evaluated
            .contains("governance.wlan_protocol_hygiene")
    );
    assert!(
        !r_clean
            .findings
            .iter()
            .any(|f| f.rule == "governance.wlan_protocol_hygiene")
    );
}

fn roam_event_line(
    id: &str,
    ts_ms: u64,
    client_mac: &str,
    from_ap: &str,
    to_ap: &str,
    prev_sig: Option<&str>,
    new_sig: Option<&str>,
) -> uniscope::events::StreamLine {
    let mut params = json!({
        "CLIENT": {"id": client_mac, "name": "test-client"},
        "DEVICE_FROM": {"id": from_ap},
        "DEVICE_TO": {"id": to_ap},
    });
    if let Some(p) = prev_sig {
        params["PREVIOUS_SIGNAL_STRENGTH"] = json!({"name": p});
    }
    if let Some(n) = new_sig {
        params["SIGNAL_STRENGTH"] = json!({"name": n});
    }
    uniscope::events::StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(NOW),
        id: id.to_string(),
        ts_ms,
        record: json!({
            "id": id,
            "timestamp": ts_ms,
            "key": "CLIENT_ROAMED_2",
            "parameters": params,
        }),
    }
}

/// Roams that share a timestamp have no known order: the feed carries a
/// millisecond timestamp and an opaque id, nothing more. Counting "A then B
/// then A" across them would mean reading chronology out of id order.
#[test]
fn roams_sharing_a_timestamp_are_not_counted_as_alternations() {
    let rs = Ruleset::embedded().unwrap();
    let (ap_a, ap_b) = ("02:00:00:00:aa:01", "02:00:00:00:aa:02");
    let names = std::collections::BTreeMap::new();
    let run = |events: Vec<uniscope::events::StreamLine>| {
        let stream = uniscope::events::FilteredEventStream {
            events,
            gaps: 0,
            anomalies: 0,
        };
        let mut report = uniscope::check::CheckReport::default();
        uniscope::check::roaming_event_rules(&mut report, Some(&stream), &rs, &names, &names);
        report
    };
    let roam = |id: &str, ts: u64, forward: bool| {
        let (from, to) = if forward { (ap_a, ap_b) } else { (ap_b, ap_a) };
        roam_event_line(id, ts, CLI, from, to, Some("-62"), Some("-64"))
    };
    let ping_pong = |r: &uniscope::check::CheckReport| {
        (
            r.findings
                .iter()
                .filter(|f| f.rule == "roaming.client_ping_pong")
                .count(),
            r.indeterminate
                .iter()
                .filter(|i| i.rule == "roaming.client_ping_pong")
                .count(),
        )
    };

    // Five roams in one millisecond whose ids happen to sort into a perfect
    // A->B, B->A, ... sequence. Sorted by id this is four alternations, over
    // the default threshold of four. Nothing orders them, so it is unknown.
    let tied = run((0..5)
        .map(|i| roam(&format!("t-{i}"), NOW, i % 2 == 0))
        .collect());
    assert_eq!(ping_pong(&tied), (0, 1), "{:#?}", tied.findings);
    let reason = &tied
        .indeterminate
        .iter()
        .find(|i| i.rule == "roaming.client_ping_pong")
        .unwrap()
        .reason;
    assert!(
        reason.contains("5 cross-AP roam event(s)") && reason.contains("share a timestamp"),
        "{reason}"
    );

    // The verdict must not depend on how ids are spelled: the same five
    // roams with ids that sort the other way give the same answer.
    let relabelled = run((0..5)
        .map(|i| roam(&format!("t-{}", 9 - i), NOW, i % 2 == 0))
        .collect());
    assert_eq!(ping_pong(&relabelled), ping_pong(&tied));

    // Control: the same five roams one minute apart are in a known order and
    // are reported.
    let spaced = run((0..5)
        .map(|i| roam(&format!("s-{i}"), NOW - (5 - i) * 60_000, i % 2 == 0))
        .collect());
    assert_eq!(ping_pong(&spaced), (1, 0), "{:#?}", spaced.indeterminate);

    // A reported finding says how many roams were left out. Five ordered
    // roams give four alternations; two more share a later timestamp.
    let mut with_extra: Vec<_> = (0..5)
        .map(|i| roam(&format!("s-{i}"), NOW - (9 - i) * 60_000, i % 2 == 0))
        .collect();
    with_extra.push(roam("x-0", NOW, false));
    with_extra.push(roam("x-1", NOW, true));
    let mixed = run(with_extra);
    assert_eq!(ping_pong(&mixed), (1, 0));
    let finding = mixed
        .findings
        .iter()
        .find(|f| f.rule == "roaming.client_ping_pong")
        .unwrap();
    assert!(
        finding.summary.contains("4 immediate alternations"),
        "tied roams were counted: {}",
        finding.summary
    );
    assert!(
        finding
            .evidence()
            .iter()
            .any(|e| e.name == "roams left out" && e.value.starts_with("2 roam event(s)")),
        "{:#?}",
        finding.evidence()
    );

    // Control: one tied pair that could not reach the threshold even if both
    // counted stays quiet — no finding, and no Indeterminate either.
    let harmless = run(vec![roam("h-0", NOW, true), roam("h-1", NOW, false)]);
    assert_eq!(
        ping_pong(&harmless),
        (0, 0),
        "{:#?}",
        harmless.indeterminate
    );
}

#[test]
fn roaming_client_ping_pong_sliding_window_gap_downgrade_and_same_ap_ignored() {
    let rs = Ruleset::embedded().unwrap();
    let ap_a = "02:00:00:00:aa:01";
    let ap_b = "02:00:00:00:aa:02";
    let mut dev_names = std::collections::BTreeMap::new();
    dev_names.insert(ap_a.to_string(), "living-ap".to_string());
    dev_names.insert(ap_b.to_string(), "office-ap".to_string());
    let mut cli_names = std::collections::BTreeMap::new();
    cli_names.insert(CLI.to_string(), "pixel-phone".to_string());

    // 1. events = None -> Indeterminate for both roaming rules, neither in rules_evaluated.
    let mut r_none = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(&mut r_none, None, &rs, &cli_names, &dev_names);
    assert!(!r_none.rules_evaluated.contains("roaming.client_ping_pong"));
    assert!(
        r_none
            .indeterminate
            .iter()
            .any(|i| i.rule == "roaming.client_ping_pong")
    );
    assert!(
        r_none
            .indeterminate
            .iter()
            .any(|i| i.rule == "roaming.client_roam_sticky_or_degraded")
    );

    // 2. 5 alternating cross-AP roams within 40m = 4 alternations (>= 4) on clean stream -> Warn/High.
    let make_clean_events = || {
        (0..5u64)
            .map(|i| {
                let (from, to) = if i % 2 == 0 {
                    (ap_a, ap_b)
                } else {
                    (ap_b, ap_a)
                };
                roam_event_line(
                    &format!("pp-{i}"),
                    NOW - (5 - i) * 10 * 60_000,
                    CLI,
                    from,
                    to,
                    Some("-62"),
                    Some("-64"),
                )
            })
            .collect::<Vec<_>>()
    };
    let clean_stream = uniscope::events::FilteredEventStream {
        events: make_clean_events(),
        gaps: 0,
        anomalies: 0,
    };
    let mut r_clean = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut r_clean,
        Some(&clean_stream),
        &rs,
        &cli_names,
        &dev_names,
    );
    let pp: Vec<_> = r_clean
        .findings
        .iter()
        .filter(|f| f.rule == "roaming.client_ping_pong")
        .collect();
    assert_eq!(pp.len(), 1, "expected 1 ping-pong finding: {pp:#?}");
    assert_eq!(pp[0].severity, Severity::Warn);
    assert_eq!(pp[0].confidence, Confidence::High);
    assert!(pp[0].summary.contains("living-ap"));
    assert!(pp[0].summary.contains("office-ap"));
    assert!(pp[0].summary.contains("hot-cell overlap oscillation"));

    // 3. Same burst on a gapped stream -> downgraded to Info/Medium with caveat.
    let gapped_stream = uniscope::events::FilteredEventStream {
        events: make_clean_events(),
        gaps: 1,
        anomalies: 0,
    };
    let mut r_gap = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut r_gap,
        Some(&gapped_stream),
        &rs,
        &cli_names,
        &dev_names,
    );
    let pp_gap: Vec<_> = r_gap
        .findings
        .iter()
        .filter(|f| f.rule == "roaming.client_ping_pong")
        .collect();
    assert_eq!(pp_gap.len(), 1);
    assert_eq!(pp_gap[0].severity, Severity::Info);
    assert_eq!(pp_gap[0].confidence, Confidence::Medium);
    assert!(pp_gap[0].summary.contains("1 gap(s)"));

    // 4. Same-AP band shifts (from == to) and spread-out roams (> 1h apart) must NOT fire.
    let mut non_pp = Vec::new();
    for i in 0..8u64 {
        // Same-AP roams within 10 minutes
        non_pp.push(roam_event_line(
            &format!("same-{i}"),
            NOW - (8 - i) * 60_000,
            CLI,
            ap_a,
            ap_a,
            Some("-65"),
            Some("-66"),
        ));
    }
    for i in 0..5u64 {
        // Cross-AP roams spaced 45 minutes apart (at most 1 alternation per 1h window)
        let (from, to) = if i % 2 == 0 {
            (ap_a, ap_b)
        } else {
            (ap_b, ap_a)
        };
        non_pp.push(roam_event_line(
            &format!("slow-{i}"),
            NOW - (5 - i) * 45 * 60_000,
            CLI,
            from,
            to,
            Some("-70"),
            Some("-65"),
        ));
    }
    let non_pp_stream = uniscope::events::FilteredEventStream {
        events: non_pp,
        gaps: 0,
        anomalies: 0,
    };
    let mut r_quiet = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut r_quiet,
        Some(&non_pp_stream),
        &rs,
        &cli_names,
        &dev_names,
    );
    assert!(r_quiet.rules_evaluated.contains("roaming.client_ping_pong"));
    assert!(
        !r_quiet
            .findings
            .iter()
            .any(|f| f.rule == "roaming.client_ping_pong"),
        "same-AP band shifts and >1h-spaced roams must not fire ping-pong: {:#?}",
        r_quiet.findings
    );

    // 5. Intervening AP C breaks immediate {A, B} reversals: A->B->C->B->A->B->C->B->A->B
    //    must NOT fire {A, B} ping-pong!
    let ap_c = "02:00:00:00:aa:03";
    let seq = [
        (ap_a, ap_b),
        (ap_b, ap_c),
        (ap_c, ap_b),
        (ap_b, ap_a),
        (ap_a, ap_b),
        (ap_b, ap_c),
        (ap_c, ap_b),
        (ap_b, ap_a),
        (ap_a, ap_b),
        (ap_b, ap_c),
        (ap_c, ap_b),
        (ap_b, ap_a),
        (ap_a, ap_b),
    ];
    let interleaved_events: Vec<_> = seq
        .iter()
        .enumerate()
        .map(|(i, &(from, to))| {
            roam_event_line(
                &format!("abc-{i}"),
                NOW - (20 - i as u64) * 60_000,
                CLI,
                from,
                to,
                Some("-65"),
                Some("-66"),
            )
        })
        .collect();
    let interleaved_stream = uniscope::events::FilteredEventStream {
        events: interleaved_events,
        gaps: 0,
        anomalies: 0,
    };
    let mut r_interleaved = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut r_interleaved,
        Some(&interleaved_stream),
        &rs,
        &cli_names,
        &dev_names,
    );
    assert!(
        !r_interleaved
            .findings
            .iter()
            .any(|f| f.rule == "roaming.client_ping_pong"),
        "A->B->C->B->A->B... with intervening AP C must not fire {{A, B}} ping-pong: {:#?}",
        r_interleaved.findings
    );

    // 6. Historical roams on {A, B} outside the peak 1h episode must NOT pollute peak-episode RSSI.
    let mut mixed_hist = Vec::new();
    // 10 ancient roams 24h earlier at hot -50 dBm -> -50 dBm (1 every 3h, not ping-pong).
    for i in 0..10u64 {
        let (from, to) = if i % 2 == 0 {
            (ap_a, ap_b)
        } else {
            (ap_b, ap_a)
        };
        mixed_hist.push(roam_event_line(
            &format!("old-{i}"),
            NOW - (48 - i * 3) * 3_600_000,
            CLI,
            from,
            to,
            Some("-50"),
            Some("-50"),
        ));
    }
    // Peak 1h burst at weak -80 dBm -> -80 dBm (5 alternating roams = 4 alternations).
    for i in 0..5u64 {
        let (from, to) = if i % 2 == 0 {
            (ap_a, ap_b)
        } else {
            (ap_b, ap_a)
        };
        mixed_hist.push(roam_event_line(
            &format!("peak-{i}"),
            NOW - (5 - i) * 5 * 60_000,
            CLI,
            from,
            to,
            Some("-80"),
            Some("-80"),
        ));
    }
    let mixed_stream = uniscope::events::FilteredEventStream {
        events: mixed_hist,
        gaps: 0,
        anomalies: 0,
    };
    let mut r_mixed = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut r_mixed,
        Some(&mixed_stream),
        &rs,
        &cli_names,
        &dev_names,
    );
    let pp_mixed = r_mixed
        .findings
        .iter()
        .find(|f| f.rule == "roaming.client_ping_pong")
        .expect("peak 1h burst should fire");
    assert!(
        pp_mixed.summary.contains("-80.0 dBm -> -80.0 dBm")
            && pp_mixed.summary.contains("weak cell-edge flap"),
        "historical -50 dBm roams must not pollute peak 1h episode RSSI: {}",
        pp_mixed.summary
    );
}

#[test]
fn roaming_client_sticky_or_degraded_triggers_controls_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let ap_a = "02:00:00:00:aa:01";
    let ap_b = "02:00:00:00:aa:02";
    let empty_names = std::collections::BTreeMap::new();

    // 1. Stream with 0 signal-paired cross-AP roams (including same-AP band
    //    shifts carrying signal pairs!) -> Indeterminate for sticky/degraded,
    //    NEVER evaluated or firing sticky/degraded on same-AP shifts.
    let no_sig_stream = uniscope::events::FilteredEventStream {
        events: vec![
            roam_event_line("ns1", NOW - 4 * HR, CLI, ap_a, ap_b, None, None),
            roam_event_line(
                "same1",
                NOW - 3 * HR,
                CLI,
                ap_a,
                ap_a,
                Some("-82"),
                Some("-88"),
            ),
            roam_event_line(
                "same2",
                NOW - 2 * HR,
                CLI,
                ap_a,
                ap_a,
                Some("-83"),
                Some("-89"),
            ),
            roam_event_line("same3", NOW - HR, CLI, ap_a, ap_a, Some("-84"), Some("-90")),
        ],
        gaps: 0,
        anomalies: 0,
    };
    let mut r_nosig = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut r_nosig,
        Some(&no_sig_stream),
        &rs,
        &empty_names,
        &empty_names,
    );
    assert!(
        !r_nosig
            .rules_evaluated
            .contains("roaming.client_roam_sticky_or_degraded")
    );
    assert!(
        r_nosig
            .indeterminate
            .iter()
            .any(|i| i.rule == "roaming.client_roam_sticky_or_degraded")
    );

    // 2. Three clients:
    //    - sticky_cli: 3 roams from -80 dBm -> -65 dBm (sticky entry <= -78 dBm) -> fires Info/Medium.
    //    - degraded_cli: 4 roams, 3 drop by >= 5 dB (-65 -> -72) (75% >= 60% and >= 3) -> fires Info/Medium.
    //    - healthy_cli: 4 roams from -70 -> -62 (not sticky, not degraded) -> stays quiet.
    let sticky_cli = "02:00:00:00:c1:01";
    let degraded_cli = "02:00:00:00:c1:02";
    let healthy_cli = "02:00:00:00:c1:03";
    let events = vec![
        roam_event_line(
            "s1",
            NOW - 3 * HR,
            sticky_cli,
            ap_a,
            ap_b,
            Some("-80"),
            Some("-64"),
        ),
        roam_event_line(
            "s2",
            NOW - 2 * HR,
            sticky_cli,
            ap_b,
            ap_a,
            Some("-79"),
            Some("-66"),
        ),
        roam_event_line(
            "s3",
            NOW - HR,
            sticky_cli,
            ap_a,
            ap_b,
            Some("-82"),
            Some("-65"),
        ),
        roam_event_line(
            "d1",
            NOW - 4 * HR,
            degraded_cli,
            ap_a,
            ap_b,
            Some("-65"),
            Some("-72"),
        ),
        roam_event_line(
            "d2",
            NOW - 3 * HR,
            degraded_cli,
            ap_b,
            ap_a,
            Some("-66"),
            Some("-73"),
        ),
        roam_event_line(
            "d3",
            NOW - 2 * HR,
            degraded_cli,
            ap_a,
            ap_b,
            Some("-64"),
            Some("-70"),
        ),
        roam_event_line(
            "d4",
            NOW - HR,
            degraded_cli,
            ap_b,
            ap_a,
            Some("-68"),
            Some("-67"),
        ),
        roam_event_line(
            "h1",
            NOW - 4 * HR,
            healthy_cli,
            ap_a,
            ap_b,
            Some("-70"),
            Some("-62"),
        ),
        roam_event_line(
            "h2",
            NOW - 3 * HR,
            healthy_cli,
            ap_b,
            ap_a,
            Some("-71"),
            Some("-63"),
        ),
        roam_event_line(
            "h3",
            NOW - 2 * HR,
            healthy_cli,
            ap_a,
            ap_b,
            Some("-69"),
            Some("-60"),
        ),
        roam_event_line(
            "h4",
            NOW - HR,
            healthy_cli,
            ap_b,
            ap_a,
            Some("-72"),
            Some("-64"),
        ),
    ];
    let stream = uniscope::events::FilteredEventStream {
        events,
        gaps: 0,
        anomalies: 0,
    };
    let mut report = uniscope::check::CheckReport::default();
    uniscope::check::roaming_event_rules(
        &mut report,
        Some(&stream),
        &rs,
        &empty_names,
        &empty_names,
    );
    assert!(
        report
            .rules_evaluated
            .contains("roaming.client_roam_sticky_or_degraded")
    );
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "roaming.client_roam_sticky_or_degraded")
        .collect();
    assert_eq!(hits.len(), 2, "expected sticky + degraded only: {hits:#?}");
    assert!(hits.iter().all(|f| {
        f.sle == SleClass::Roaming
            && f.severity == Severity::Info
            && f.confidence == Confidence::Medium
            && f.summary.contains("AP-side uplink RSSI")
    }));
    assert!(hits.iter().any(|f| {
        matches!(&f.subject, uniscope::check::Subject::Client { mac, .. } if mac == sticky_cli)
            && f.summary.contains("sticky")
    }));
    assert!(hits.iter().any(|f| {
        matches!(&f.subject, uniscope::check::Subject::Client { mac, .. } if mac == degraded_cli)
            && f.summary.contains("signal-degrading")
    }));
}

#[test]
fn client_tx_retry_sustained_cotemporal_dedupe_wired_exclusion_and_weak_fixed_ap_pin() {
    let rs = Ruleset::embedded().unwrap();
    let bad_cli = "02:00:00:00:e1:01";
    let ok_cli = "02:00:00:00:e1:02";
    let wired_cli = "02:00:00:00:e1:03";
    let short_cli = "02:00:00:00:e1:04";
    let pinned_cli = "02:00:00:00:e1:05";
    let ap_mac = "02:00:00:00:aa:01";

    // 1. 8 clocked snapshots:
    //    - bad_cli: median 28% retries (>= 20%), powersave_enabled true in 6/8 -> Warn/Medium.
    //    - ok_cli: median 5% retries -> quiet.
    //    - wired_cli: is_wired=true even with bogus retry field -> excluded.
    //    - short_cli: only present in 3 snapshots -> counted in site-scoped Indeterminate.
    //    - pinned_cli: fixed_ap_enabled=true + fixed_ap_mac + median signal -76 dBm (<= -72) -> Info/High.
    let snaps: Vec<Map<String, Value>> = (0..8usize)
        .map(|i| {
            let mut sta = vec![
                json!({
                    "mac": bad_cli,
                    "name": "iot-cam",
                    "is_wired": false,
                    "ap_mac": ap_mac,
                    "signal": -68.0,
                    "wifi_tx_retries_percentage": 28.0,
                    "powersave_enabled": i < 6
                }),
                json!({
                    "mac": ok_cli,
                    "name": "laptop",
                    "is_wired": false,
                    "ap_mac": ap_mac,
                    "signal": -55.0,
                    "wifi_tx_retries_percentage": 5.0,
                    "powersave_enabled": false
                }),
                json!({
                    "mac": wired_cli,
                    "name": "nas",
                    "is_wired": true,
                    "wifi_tx_retries_percentage": 95.0
                }),
                json!({
                    "mac": pinned_cli,
                    "name": "pinned-tv",
                    "is_wired": false,
                    "ap_mac": ap_mac,
                    "signal": -76.0,
                    "wifi_tx_retries_percentage": 4.0,
                    "fixed_ap_enabled": true,
                    "fixed_ap_mac": ap_mac
                }),
            ];
            if i < 3 {
                sta.push(json!({
                    "mac": short_cli,
                    "name": "visitor-phone",
                    "is_wired": false,
                    "ap_mac": ap_mac,
                    "wifi_tx_retries_percentage": 35.0
                }));
            }
            let mut m = Map::new();
            m.insert("stat_sta".to_string(), json!({"data": sta}));
            m.insert(
                "stat_device".to_string(),
                json!({"data": [{"mac": ap_mac, "name": "hall-ap"}]}),
            );
            m
        })
        .collect();
    let inputs: Vec<_> = snaps
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "s",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();

    let report = uniscope::check::run_rules_over_log(&inputs, &rs);
    assert!(
        report
            .rules_evaluated
            .contains("throughput.client_tx_retry_sustained")
    );
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "throughput.client_tx_retry_sustained")
        .collect();
    assert_eq!(
        hits.len(),
        2,
        "expected bad_cli Warn + pinned_cli Info: {hits:#?}"
    );

    let retry_hit = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Client { mac, .. } if mac == bad_cli))
        .expect("bad_cli should fire");
    assert_eq!(retry_hit.severity, Severity::Warn);
    assert_eq!(retry_hit.confidence, Confidence::Medium);
    assert!(retry_hit.summary.contains("28.0%"));
    assert!(retry_hit.summary.contains("hall-ap"));
    assert!(retry_hit.summary.contains("6/8 (75%)"));
    // The reading's window is undocumented, and the finding says so (rule 5).
    assert!(
        retry_hit
            .evidence()
            .iter()
            .any(|e| e.name == "window of each reading" && e.value.starts_with("Unknown: ")),
        "{:#?}",
        retry_hit.evidence()
    );

    let pin_hit = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Client { mac, .. } if mac == pinned_cli))
        .expect("pinned_cli should fire");
    assert_eq!(pin_hit.severity, Severity::Info);
    assert_eq!(pin_hit.confidence, Confidence::High);
    assert!(pin_hit.summary.contains("fixed_ap_enabled = true"));
    assert!(pin_hit.summary.contains("hall-ap"));

    // Site-scoped Indeterminate for the 1 under-sampled wireless client (short_cli).
    assert!(
        report.indeterminate.iter().any(|i| {
            i.rule == "throughput.client_tx_retry_sustained"
                && matches!(&i.subject, Some(uniscope::check::Subject::Site { scope }) if scope == "clients")
                && i.reason.contains("1 wireless client(s)")
        }),
        "expected site-scoped Indeterminate for under-sampled client: {:#?}",
        report.indeterminate
    );

    // 2. Co-temporal dedupe: 8 snapshots sharing only 4 distinct timestamps must NOT reach 8 samples.
    let dup_inputs: Vec<_> = snaps
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "dup",
            integrity_hash: None,
            collected_at_ms: Some(NOW + (i as u64 / 2) * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r_dup = uniscope::check::run_rules_over_log(&dup_inputs, &rs);
    assert!(
        !r_dup.findings.iter().any(|f| {
            f.rule == "throughput.client_tx_retry_sustained" && f.severity == Severity::Warn
        }),
        "co-temporal duplicates must not inflate retry sample count to 8"
    );
    assert!(
        r_dup
            .indeterminate
            .iter()
            .any(|i| i.rule == "throughput.client_tx_retry_sustained" && i.subject.is_none()),
        "fewer than 8 distinct clocked retry snapshots must emit top-level Indeterminate"
    );
}

#[test]
fn port_errors_or_flaps_climbing_acceptance_reboot_skip_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let sw_mac = "02:00:00:00:d1:01";
    let reboot_mac = "02:00:00:00:d1:02";

    let snap_with_ports = |devs: Value| {
        let mut m = Map::new();
        m.insert("stat_device".to_string(), json!({"data": devs}));
        m
    };

    // 1. Climbing rx_errors across 2 non-reboot intervals (0 -> 2 -> 5), plus
    //    separate ports testing link_down_count +2 flaps and stp_state == "blocking",
    //    plus a clean port (zero deltas) and a rebooted device whose uptime drops
    //    10_000 -> 200 while rx_errors jumps 0 -> 50 (MUST BE SKIPPED!).
    let s0 = snap_with_ports(json!([
        {
            "mac": sw_mac,
            "name": "core-sw",
            "uptime": 10_000,
            "port_table": [
                {"port_idx": 1, "name": "uplink-err", "rx_errors": 0, "tx_errors": 0, "link_down_count": 0, "stp_state": "forwarding"},
                {"port_idx": 2, "name": "flappy-ap", "rx_errors": 0, "tx_errors": 0, "link_down_count": 1, "stp_state": "forwarding"},
                {"port_idx": 3, "name": "stp-loop", "rx_errors": 0, "tx_errors": 0, "link_down_count": 0, "stp_state": "forwarding"},
                {"port_idx": 4, "name": "clean-port", "rx_errors": 4, "tx_errors": 1, "link_down_count": 1, "stp_state": "forwarding"}
            ]
        },
        {
            "mac": reboot_mac,
            "name": "rebooted-sw",
            "uptime": 10_000,
            "port_table": [
                {"port_idx": 1, "name": "port1", "rx_errors": 0, "tx_errors": 0, "link_down_count": 0, "stp_state": "forwarding"}
            ]
        }
    ]));
    let s1 = snap_with_ports(json!([
        {
            "mac": sw_mac,
            "name": "core-sw",
            "uptime": 13_600,
            "port_table": [
                {"port_idx": 1, "name": "uplink-err", "rx_errors": 2, "tx_errors": 0, "link_down_count": 0, "stp_state": "forwarding"},
                {"port_idx": 2, "name": "flappy-ap", "rx_errors": 0, "tx_errors": 0, "link_down_count": 2, "stp_state": "forwarding"},
                {"port_idx": 3, "name": "stp-loop", "rx_errors": 0, "tx_errors": 0, "link_down_count": 0, "stp_state": "forwarding"},
                {"port_idx": 4, "name": "clean-port", "rx_errors": 4, "tx_errors": 1, "link_down_count": 1, "stp_state": "forwarding"}
            ]
        },
        {
            "mac": reboot_mac,
            "name": "rebooted-sw",
            "uptime": 200,
            "port_table": [
                {"port_idx": 1, "name": "port1", "rx_errors": 50, "tx_errors": 20, "link_down_count": 5, "stp_state": "forwarding"}
            ]
        }
    ]));
    let s2 = snap_with_ports(json!([
        {
            "mac": sw_mac,
            "name": "core-sw",
            "uptime": 17_200,
            "port_table": [
                {"port_idx": 1, "name": "uplink-err", "rx_errors": 5, "tx_errors": 0, "link_down_count": 0, "stp_state": "forwarding"},
                {"port_idx": 2, "name": "flappy-ap", "rx_errors": 0, "tx_errors": 0, "link_down_count": 3, "stp_state": "forwarding"},
                {"port_idx": 3, "name": "stp-loop", "rx_errors": 0, "tx_errors": 0, "link_down_count": 0, "stp_state": "blocking"},
                {"port_idx": 4, "name": "clean-port", "rx_errors": 4, "tx_errors": 1, "link_down_count": 1, "stp_state": "forwarding"}
            ]
        },
        {
            "mac": reboot_mac,
            "name": "rebooted-sw",
            "uptime": 3_800,
            "port_table": [
                {"port_idx": 1, "name": "port1", "rx_errors": 50, "tx_errors": 20, "link_down_count": 5, "stp_state": "forwarding"}
            ]
        }
    ]));

    let inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "s0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &s0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "s1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &s1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "s2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &s2,
            fetches: &[],
        },
    ];
    let report = uniscope::check::run_rules_over_log(&inputs, &rs);
    assert!(
        report
            .rules_evaluated
            .contains("ap_health.port_errors_or_flaps_climbing")
    );
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.port_errors_or_flaps_climbing")
        .collect();
    assert_eq!(
        hits.len(),
        3,
        "expected exactly 3 findings (port 1 errors, port 2 flaps, port 3 stp blocking) and 0 on rebooted-sw or clean-port: {hits:#?}"
    );
    assert!(hits.iter().all(|f| {
        f.sle == SleClass::ApHealth && f.confidence == Confidence::High && !f.falsifier.is_empty()
    }));
    let err_hit = hits
        .iter()
        .find(|f| {
            f.summary.contains("port_table[1] (uplink-err)") && f.summary.contains("rx_errors=+5")
        })
        .expect("missing climbing rx_errors finding");
    assert_eq!(err_hit.severity, Severity::Warn);
    let flap_hit = hits
        .iter()
        .find(|f| {
            f.summary.contains("port_table[2] (flappy-ap)") && f.summary.contains("+2 flap(s)")
        })
        .expect("missing link_down_count flap finding");
    assert_eq!(flap_hit.severity, Severity::Warn);
    let stp_hit = hits
        .iter()
        .find(|f| {
            f.summary.contains("port_table[3] (stp-loop)")
                && f.summary.contains("standing STP blocked port")
        })
        .expect("missing standing stp_state blocking finding");
    assert_eq!(
        stp_hit.severity,
        Severity::Info,
        "standing STP blocking with zero STP state-change delta must be Info, not Warn"
    );
    assert!(
        !hits.iter().any(|f| {
            matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == reboot_mac)
        }),
        "reboot counter reset (uptime 10_000 -> 200) must be skipped and NOT fire: {hits:#?}"
    );

    // 1b. Absent rx_errors while tx_errors climbs must print `rx_errors=absent`, NEVER `+0`.
    let abs0 = snap_with_ports(json!([{
        "mac": sw_mac,
        "name": "core-sw",
        "uptime": 10_000,
        "port_table": [{"port_idx": 5, "name": "tx-only", "tx_errors": 0}]
    }]));
    let abs1 = snap_with_ports(json!([{
        "mac": sw_mac,
        "name": "core-sw",
        "uptime": 13_600,
        "port_table": [{"port_idx": 5, "name": "tx-only", "tx_errors": 15}]
    }]));
    let abs_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "a0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &abs0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "a1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &abs1,
            fetches: &[],
        },
    ];
    let r_abs = uniscope::check::run_rules_over_log(&abs_inputs, &rs);
    let f_abs = r_abs
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.port_errors_or_flaps_climbing")
        .expect("tx_errors +15 must fire Warn");
    assert_eq!(f_abs.severity, Severity::Warn);
    assert!(
        f_abs.summary.contains("rx_errors=absent") && !f_abs.summary.contains("rx_errors=+0"),
        "absent rx_errors must print 'absent', never '+0': {}",
        f_abs.summary
    );
    assert!(
        f_abs.evidence().iter().any(|e| {
            e.name.contains("error deltas")
                && e.value.contains("rx_errors=absent")
                && e.value.contains("tx_errors=+15")
        }),
        "error deltas evidence must print 'absent' for missing rx_errors: {:#?}",
        f_abs.evidence()
    );

    // 2. < 2 clocked snapshots -> Indeterminate and NOT in rules_evaluated.
    let single = vec![inputs[0]];
    let r_single = uniscope::check::run_rules_over_log(&single, &rs);
    assert!(
        !r_single
            .rules_evaluated
            .contains("ap_health.port_errors_or_flaps_climbing")
    );
    assert!(
        r_single
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.port_errors_or_flaps_climbing"),
        "< 2 clocked snapshots must emit Indeterminate: {:#?}",
        r_single.indeterminate
    );
}

/// A device that reports no `port_table` has not been assessed by the port
/// rules, and they say so. A device that reports an empty table has no ports,
/// and they stay quiet about it.
#[test]
fn a_device_without_a_port_table_is_named_not_passed_over() {
    let rs = Ruleset::embedded().unwrap();
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": "02:00:00:00:d1:01", "name": "sw-with-ports", "type": "usw", "state": 1,
             "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": 1000}]},
            {"mac": "02:00:00:00:d1:02", "name": "ap-empty-table", "type": "uap", "state": 1,
             "port_table": []},
            {"mac": "02:00:00:00:d1:03", "name": "sw-no-table", "type": "usw", "state": 1}
        ]}),
    );
    let report = run_rules(&responses, &rs, Some(NOW));
    let port_rules = [
        "ap_health.port_speed_renegotiated",
        "ap_health.port_errors_or_flaps_climbing",
        "ap_health.poe_budget_high",
    ];
    for rule in port_rules {
        let notes: Vec<&str> = report
            .indeterminate
            .iter()
            .filter(|i| i.rule == rule && i.reason.contains("reported no port_table"))
            .map(|i| i.reason.as_str())
            .collect();
        assert_eq!(
            notes.len(),
            1,
            "{rule}: one note, not one per device: {notes:#?}"
        );
        assert!(
            notes[0].starts_with("1 device(s) reported no port_table")
                && notes[0].ends_with(": sw-no-table (02:00:00:00:d1:03)"),
            "{rule}: exactly the device with no port_table is named: {}",
            notes[0]
        );
    }

    // Control: with a table on every device, none of the three rules says this.
    let mut all_present = responses.clone();
    all_present["stat_device"]["data"][2]["port_table"] = json!([]);
    let report = run_rules(&all_present, &rs, Some(NOW));
    assert!(
        !report
            .indeterminate
            .iter()
            .any(|i| i.reason.contains("reported no port_table")),
        "{:#?}",
        report.indeterminate
    );
}

#[test]
fn poe_budget_high_thresholds_active_fault_disabled_control_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let sw_warn = "02:00:00:00:d2:01";
    let sw_info = "02:00:00:00:d2:02";
    let sw_clean = "02:00:00:00:d2:03";
    let sw_fault = "02:00:00:00:d2:04";

    // 1. Warn (0.88), Info (0.78), Clean (0.20 + disabled poe_good=false negative control),
    //    and active PoE fault (poe_enable=true, poe_good=false -> Warn).
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [
            {
                "mac": sw_warn,
                "name": "sw-warn",
                "total_used_power": 132.0,
                "total_max_power": 150.0,
                "port_table": []
            },
            {
                "mac": sw_info,
                "name": "sw-info",
                "total_used_power": 117.0,
                "total_max_power": 150.0,
                "port_table": []
            },
            {
                "mac": sw_clean,
                "name": "sw-clean",
                "total_used_power": 30.0,
                "total_max_power": 150.0,
                "port_table": [
                    // CRITICAL non-PoE negative control (observed on a live gateway and switch):
                    // poe_enable=false with poe_good=false MUST NOT fire!
                    {"port_idx": 1, "name": "non-poe-port", "poe_enable": false, "poe_good": false, "poe_power": 0.0},
                    {"port_idx": 2, "name": "good-poe-port", "poe_enable": true, "poe_good": true, "poe_power": 8.2}
                ]
            },
            {
                "mac": sw_fault,
                "name": "sw-fault",
                "total_used_power": 20.0,
                "total_max_power": 150.0,
                "port_table": [
                    {"port_idx": 4, "name": "bad-cam-port", "poe_enable": true, "poe_good": false, "poe_power": 0.0}
                ]
            }
        ]}),
    );

    let report = run_rules(&responses, &rs, Some(NOW));
    assert!(report.rules_evaluated.contains("ap_health.poe_budget_high"));
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.poe_budget_high")
        .collect();
    assert_eq!(
        hits.len(),
        3,
        "expected Warn (0.88), Info (0.78), and Warn (active fault) only: {hits:#?}"
    );
    let warn_hit = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == sw_warn))
        .expect("0.88 budget must fire");
    assert_eq!(warn_hit.severity, Severity::Warn);
    assert_eq!(warn_hit.confidence, Confidence::High);
    assert!(warn_hit.summary.contains("88.0%"));

    let info_hit = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == sw_info))
        .expect("0.78 budget must fire");
    assert_eq!(info_hit.severity, Severity::Info);
    assert_eq!(info_hit.confidence, Confidence::High);
    assert!(info_hit.summary.contains("78.0%"));

    let fault_hit = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == sw_fault))
        .expect("active PoE fault must fire");
    assert_eq!(fault_hit.severity, Severity::Warn);
    assert_eq!(fault_hit.confidence, Confidence::High);
    assert!(fault_hit.summary.contains("bad-cam-port"));

    assert!(
        !hits.iter().any(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == sw_clean)),
        "0.20 budget + poe_enable=false/poe_good=false must NOT fire: {hits:#?}"
    );

    // 2. Standalone non-PoE negative control (only poe_enable=false, poe_good=false, no budget):
    //    0 findings + Indeterminate (not a fault!).
    let mut non_poe_only = Map::new();
    non_poe_only.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": sw_clean,
            "name": "non-poe-switch",
            "port_table": [
                {"port_idx": 1, "name": "eth1", "poe_enable": false, "poe_good": false}
            ]
        }]}),
    );
    let r_non_poe = run_rules(&non_poe_only, &rs, Some(NOW));
    assert!(
        !r_non_poe
            .findings
            .iter()
            .any(|f| f.rule == "ap_health.poe_budget_high"),
        "poe_enable=false/poe_good=false must never fire a finding"
    );
    assert!(
        !r_non_poe
            .rules_evaluated
            .contains("ap_health.poe_budget_high")
    );
    assert!(
        r_non_poe
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.poe_budget_high"),
        "absent PoE fields must emit Indeterminate"
    );
}

#[test]
fn mesh_backhaul_degraded_and_mesh_flap_events_controls_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let fallback_ap = "02:00:00:00:d3:01";
    let multihop_ap = "02:00:00:00:d3:02";
    let weak_snr_ap = "02:00:00:00:d3:03";
    let healthy_mesh_ap = "02:00:00:00:d3:04";
    let parent_mac = "02:00:00:00:d3:ff";

    // 1. Clocked snapshot pair exercising:
    //    - fallback_ap: wire -> wireless fallback -> Warn/High
    //    - multihop_ap: wireless + uplink_depth=2 -> Warn/High
    //    - weak_snr_ap: wireless + uplink_depth=1 + uplink.rssi=15 (< 20.0) -> Warn/Medium
    //    - healthy_mesh_ap: wireless + uplink_depth=1 + uplink.rssi=28 -> clean!
    let mut s0 = Map::new();
    s0.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": fallback_ap, "name": "garage-ap", "uplink": {"type": "wire"}},
            {"mac": multihop_ap, "name": "shed-ap", "uplink": {"type": "wireless", "rssi": 26}, "uplink_depth": 2, "uplink_ap_mac": parent_mac},
            {"mac": weak_snr_ap, "name": "patio-ap", "uplink": {"type": "wireless", "rssi": 15}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": healthy_mesh_ap, "name": "deck-ap", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac}
        ]}),
    );
    let mut s1 = Map::new();
    s1.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": fallback_ap, "name": "garage-ap", "uplink": {"type": "wireless", "rssi": 26}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": multihop_ap, "name": "shed-ap", "uplink": {"type": "wireless", "rssi": 26}, "uplink_depth": 2, "uplink_ap_mac": parent_mac},
            {"mac": weak_snr_ap, "name": "patio-ap", "uplink": {"type": "wireless", "rssi": 15}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": healthy_mesh_ap, "name": "deck-ap", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac}
        ]}),
    );
    let inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "s0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &s0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "s1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &s1,
            fetches: &[],
        },
    ];
    let report = uniscope::check::run_rules_over_log(&inputs, &rs);
    assert!(
        report
            .rules_evaluated
            .contains("ap_health.mesh_backhaul_degraded")
    );
    let hits: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.mesh_backhaul_degraded")
        .collect();
    assert_eq!(
        hits.len(),
        3,
        "expected fallback + multihop + weak_snr only (healthy_mesh_ap must stay clean): {hits:#?}"
    );
    let fb = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == fallback_ap))
        .expect("wired -> wireless fallback must fire");
    assert_eq!(fb.severity, Severity::Warn);
    assert_eq!(fb.confidence, Confidence::High);
    assert!(fb.summary.contains("wire") && fb.summary.contains("wireless"));

    let mh = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == multihop_ap))
        .expect("uplink_depth=2 must fire");
    assert_eq!(mh.severity, Severity::Warn);
    assert_eq!(mh.confidence, Confidence::High);
    assert!(mh.summary.contains("uplink_depth=2"));

    let ws = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == weak_snr_ap))
        .expect("weak SNR 15 < 20 must fire");
    assert_eq!(ws.severity, Severity::Warn);
    assert_eq!(ws.confidence, Confidence::Medium);
    assert!(ws.summary.contains("15.0 dB"));

    assert!(
        !hits.iter().any(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == healthy_mesh_ap)),
        "healthy wireless mesh (SNR 28, depth 1) must stay clean: {hits:#?}"
    );

    // 1b. Mesh-disconnect placeholder controls vs established wired baselines:
    //     - `blip_mesh_ap`: wireless -> 1-sample `wire` (`up=true, speed=1000`) -> wireless -> MUST stay clean!
    //     - `unknown_wire_ap`: unknown -> 1-sample `wire` (`up=true, speed=1000`) -> wireless -> MUST stay clean!
    //     - `down_then_one_ap`: wireless -> `wire(port_idx=-1)` -> 1-sample `wire(port_idx=1)` -> wireless -> MUST stay clean!
    //     - `neg_port_ap`: `wire` (`up=true, speed=1000, port_idx=-1`) -> wireless -> MUST stay clean!
    //     - `zero_port_ap`: `wire` (`up=true, speed=1000, port_idx=0`) -> wireless -> MUST stay clean!
    //     - `down_up_false_ap`: `wire` (`up=false`, `speed=1000`) -> wireless -> MUST stay clean!
    //     - `down_zero_speed_ap`: `wire` (`up=true`, `speed=0`) -> wireless -> MUST stay clean!
    //     - `sustained_wire_ap`: wireless -> 2-sample `wire` (`up=true, speed=1000`) -> wireless -> MUST fire!
    //     - `cotemp_speed_wire_ap`: initial co-temporal `wire` (`port_idx` absent, `100` & `1000 Mbps`) -> wireless -> MUST fire!
    let blip_mesh_ap = "02:00:00:00:d3:05";
    let down_up_false_ap = "02:00:00:00:d3:06";
    let sustained_wire_ap = "02:00:00:00:d3:07";
    let down_zero_speed_ap = "02:00:00:00:d3:08";
    let cotemp_speed_wire_ap = "02:00:00:00:d3:09";
    let neg_port_ap = "02:00:00:00:d3:0a";
    let zero_port_ap = "02:00:00:00:d3:0b";
    let unknown_wire_ap = "02:00:00:00:d3:0c";
    let down_then_one_ap = "02:00:00:00:d3:0d";
    let mut b0 = Map::new();
    b0.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": blip_mesh_ap, "name": "ac-mesh", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": unknown_wire_ap, "name": "unk-wire", "uplink": {"type": "unknown"}},
            {"mac": down_then_one_ap, "name": "down-one", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": neg_port_ap, "name": "poe-inj", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": -1}},
            {"mac": zero_port_ap, "name": "zero-port", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": 0}},
            {"mac": down_up_false_ap, "name": "down-up", "uplink": {"type": "wire", "up": false, "speed": 1000}},
            {"mac": down_zero_speed_ap, "name": "down-spd", "uplink": {"type": "wire", "up": true, "speed": 0}},
            {"mac": sustained_wire_ap, "name": "sustained-wired", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": cotemp_speed_wire_ap, "name": "cotemp-wired", "uplink": {"type": "wire", "up": true, "speed": 100}}
        ]}),
    );
    let mut b0_dup = Map::new();
    b0_dup.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": cotemp_speed_wire_ap, "name": "cotemp-wired", "uplink": {"type": "wire", "up": true, "speed": 1000}}
        ]}),
    );
    let mut b1 = Map::new();
    b1.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": blip_mesh_ap, "name": "ac-mesh", "uplink": {"type": "wire", "up": true, "speed": 1000}},
            {"mac": unknown_wire_ap, "name": "unk-wire", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": 1}},
            {"mac": down_then_one_ap, "name": "down-one", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": -1}},
            {"mac": neg_port_ap, "name": "poe-inj", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": zero_port_ap, "name": "zero-port", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_up_false_ap, "name": "down-up", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_zero_speed_ap, "name": "down-spd", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": sustained_wire_ap, "name": "sustained-wired", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": 1}},
            {"mac": cotemp_speed_wire_ap, "name": "cotemp-wired", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac}
        ]}),
    );
    let mut b2 = Map::new();
    b2.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": blip_mesh_ap, "name": "ac-mesh", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": unknown_wire_ap, "name": "unk-wire", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_then_one_ap, "name": "down-one", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": 1}},
            {"mac": neg_port_ap, "name": "poe-inj", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": zero_port_ap, "name": "zero-port", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_up_false_ap, "name": "down-up", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_zero_speed_ap, "name": "down-spd", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": sustained_wire_ap, "name": "sustained-wired", "uplink": {"type": "wire", "up": true, "speed": 1000, "port_idx": 1}},
            {"mac": cotemp_speed_wire_ap, "name": "cotemp-wired", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac}
        ]}),
    );
    let mut b3 = Map::new();
    b3.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": blip_mesh_ap, "name": "ac-mesh", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": unknown_wire_ap, "name": "unk-wire", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_then_one_ap, "name": "down-one", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": neg_port_ap, "name": "poe-inj", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": zero_port_ap, "name": "zero-port", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_up_false_ap, "name": "down-up", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": down_zero_speed_ap, "name": "down-spd", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": sustained_wire_ap, "name": "sustained-wired", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac},
            {"mac": cotemp_speed_wire_ap, "name": "cotemp-wired", "uplink": {"type": "wireless", "rssi": 28}, "uplink_depth": 1, "uplink_ap_mac": parent_mac}
        ]}),
    );
    let blip_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "b0a",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &b0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "b0b",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &b0_dup,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "b1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &b1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "b2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &b2,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "b3",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 3 * HR),
            responses: &b3,
            fetches: &[],
        },
    ];
    let blip_report = uniscope::check::run_rules_over_log(&blip_inputs, &rs);
    let mut blip_macs: Vec<String> = blip_report
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.mesh_backhaul_degraded")
        .filter_map(|f| match &f.subject {
            uniscope::check::Subject::Device { mac, .. } => Some(mac.clone()),
            _ => None,
        })
        .collect();
    blip_macs.sort();
    assert_eq!(
        blip_macs,
        vec![
            sustained_wire_ap.to_string(),
            cotemp_speed_wire_ap.to_string()
        ],
        "expected only sustained/initial physical wired APs to fire fallback, not 1-sample blips or port_idx=-1: {blip_report:#?}"
    );

    // 2. mesh_flap_events: >= 4 events -> Warn/High; with gaps > 0 -> Info/Medium;
    //    < 4 events -> clean; None stream -> Indeterminate.
    let make_mesh_event = |idx: u64, key: &str, mac: &str| uniscope::events::StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(NOW),
        id: format!("mesh-{idx}"),
        ts_ms: NOW - (10 - idx) * 60_000,
        record: json!({
            "id": format!("mesh-{idx}"),
            "timestamp": NOW - (10 - idx) * 60_000,
            "key": key,
            "parameters": {
                "DEVICE": {"id": mac},
                "MESH_PARENT": {"name": "main-ap"}
            }
        }),
    };
    let mut names = std::collections::BTreeMap::new();
    names.insert(fallback_ap.to_string(), "garage-ap".to_string());

    let clean_stream = uniscope::events::FilteredEventStream {
        events: vec![
            make_mesh_event(0, "DEVICE_MESHED", fallback_ap),
            make_mesh_event(1, "DEVICE_STOP_MESH", fallback_ap),
            make_mesh_event(2, "DEVICE_MESHED", fallback_ap),
            make_mesh_event(3, "DEVICE_STOP_MESH", fallback_ap),
            // Only 3 events on multihop_ap -> below threshold, must not fire.
            make_mesh_event(4, "DEVICE_MESHED", multihop_ap),
            make_mesh_event(5, "DEVICE_STOP_MESH", multihop_ap),
            make_mesh_event(6, "DEVICE_MESHED", multihop_ap),
        ],
        gaps: 0,
        anomalies: 0,
    };
    let mut ev_report = uniscope::check::CheckReport::default();
    uniscope::check::mesh_flap_events(&mut ev_report, Some(&clean_stream), &names);
    assert!(
        ev_report
            .rules_evaluated
            .contains("ap_health.mesh_backhaul_degraded")
    );
    assert_eq!(ev_report.findings.len(), 1, "{:#?}", ev_report.findings);
    assert_eq!(ev_report.findings[0].severity, Severity::Warn);
    assert_eq!(ev_report.findings[0].confidence, Confidence::High);

    let gapped_stream = uniscope::events::FilteredEventStream {
        events: clean_stream.events,
        gaps: 1,
        anomalies: 0,
    };
    let mut gapped_report = uniscope::check::CheckReport::default();
    uniscope::check::mesh_flap_events(&mut gapped_report, Some(&gapped_stream), &names);
    assert_eq!(
        gapped_report.findings.len(),
        1,
        "{:#?}",
        gapped_report.findings
    );
    assert_eq!(gapped_report.findings[0].severity, Severity::Info);
    assert_eq!(gapped_report.findings[0].confidence, Confidence::Medium);

    let mut missing_ev_report = uniscope::check::CheckReport::default();
    uniscope::check::mesh_flap_events(&mut missing_ev_report, None, &names);
    assert!(
        missing_ev_report
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.mesh_backhaul_degraded"),
        "None event stream must emit Indeterminate"
    );

    // 2b. 4 identical DEVICE_MESHED rows without DEVICE_STOP_MESH must NOT fire mesh flapping.
    let dup_stream = uniscope::events::FilteredEventStream {
        events: vec![
            make_mesh_event(0, "DEVICE_MESHED", fallback_ap),
            make_mesh_event(1, "DEVICE_MESHED", fallback_ap),
            make_mesh_event(2, "DEVICE_MESHED", fallback_ap),
            make_mesh_event(3, "DEVICE_MESHED", fallback_ap),
        ],
        gaps: 0,
        anomalies: 0,
    };
    let mut dup_report = uniscope::check::CheckReport::default();
    uniscope::check::mesh_flap_events(&mut dup_report, Some(&dup_stream), &names);
    assert!(
        dup_report.findings.is_empty(),
        "4 identical DEVICE_MESHED rows without STOP_MESH alternation must stay quiet: {:#?}",
        dup_report.findings
    );

    // 2c. Transitions that share a timestamp have no known order, so they
    //     are not counted as flips. Four in one millisecond would read as
    //     three flips if sorted by id; the honest answer is "unknown".
    let tied_event = |idx: u64, key: &str| uniscope::events::StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(NOW),
        id: format!("tied-{idx}"),
        ts_ms: NOW,
        record: json!({
            "id": format!("tied-{idx}"),
            "timestamp": NOW,
            "key": key,
            "parameters": {"DEVICE": {"id": fallback_ap}}
        }),
    };
    let tied_stream = uniscope::events::FilteredEventStream {
        events: vec![
            tied_event(0, "DEVICE_MESHED"),
            tied_event(1, "DEVICE_STOP_MESH"),
            tied_event(2, "DEVICE_MESHED"),
            tied_event(3, "DEVICE_STOP_MESH"),
        ],
        gaps: 0,
        anomalies: 0,
    };
    let mut tied_report = uniscope::check::CheckReport::default();
    uniscope::check::mesh_flap_events(&mut tied_report, Some(&tied_stream), &names);
    assert!(
        tied_report.findings.is_empty(),
        "same-millisecond transitions were counted as flips: {:#?}",
        tied_report.findings
    );
    let tied_reasons: Vec<&str> = tied_report
        .indeterminate
        .iter()
        .filter(|i| i.rule == "ap_health.mesh_backhaul_degraded")
        .map(|i| i.reason.as_str())
        .collect();
    assert_eq!(tied_reasons.len(), 1, "{tied_reasons:#?}");
    assert!(
        tied_reasons[0].contains("4 mesh transition event(s)")
            && tied_reasons[0].contains("share a timestamp"),
        "{}",
        tied_reasons[0]
    );

    // 3. Absent stat_device and absent uplink_type both emit Indeterminate.
    let r_empty = run_rules(&Map::new(), &rs, Some(NOW));
    assert!(
        !r_empty
            .rules_evaluated
            .contains("ap_health.mesh_backhaul_degraded")
    );
    assert!(
        r_empty
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.mesh_backhaul_degraded")
    );

    let mut no_uplink = Map::new();
    no_uplink.insert(
        "stat_device".to_string(),
        json!({"data": [{"mac": fallback_ap, "name": "no-uplink-ap"}]}),
    );
    let r_no_uplink = run_rules(&no_uplink, &rs, Some(NOW));
    assert!(
        !r_no_uplink
            .rules_evaluated
            .contains("ap_health.mesh_backhaul_degraded")
    );
    assert!(
        r_no_uplink
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.mesh_backhaul_degraded"
                && i.reason.contains("uplink.type"))
    );
}

#[test]
fn device_temperature_elevated_absolute_self_relative_jump_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();
    let warn_dev = "02:00:00:00:d4:01";
    let info_dev = "02:00:00:00:d4:02";
    let cool_dev = "02:00:00:00:d4:03";
    let jump_dev = "02:00:00:00:d4:04";
    let mild_rise_dev = "02:00:00:00:d4:05";

    // 1. Absolute thresholds: 86C -> Warn/High, 77C -> Info/High, 60C -> clean.
    let mut abs_resp = Map::new();
    abs_resp.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": warn_dev, "name": "hot-sw", "has_temperature": true, "general_temperature": 86.0},
            {"mac": info_dev, "name": "warm-sw", "has_temperature": true, "general_temperature": 77.0},
            {"mac": cool_dev, "name": "cool-sw", "has_temperature": true, "general_temperature": 60.0}
        ]}),
    );
    let r_abs = run_rules(&abs_resp, &rs, Some(NOW));
    assert!(
        r_abs
            .rules_evaluated
            .contains("ap_health.device_temperature_elevated")
    );
    let hits: Vec<_> = r_abs
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.device_temperature_elevated")
        .collect();
    assert_eq!(
        hits.len(),
        2,
        "expected 86C Warn + 77C Info only: {hits:#?}"
    );

    let w = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == warn_dev))
        .expect("86C must fire Warn");
    assert_eq!(w.severity, Severity::Warn);
    assert_eq!(w.confidence, Confidence::High);

    let inf = hits
        .iter()
        .find(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == info_dev))
        .expect("77C must fire Info");
    assert_eq!(inf.severity, Severity::Info);
    assert_eq!(inf.confidence, Confidence::High);

    assert!(
        !hits.iter().any(|f| matches!(&f.subject, uniscope::check::Subject::Device { mac, .. } if mac == cool_dev)),
        "60C must stay clean"
    );

    // 2. Self-relative thermal jump: 9 baseline samples at 45C + 3 recent samples at 62C
    //    (+17C >= +15C, still below 75C Info band!) -> Warn/Medium!
    //    Control: 9 baseline at 45C + 3 recent at 55C (+10C < +15C) -> clean!
    let snaps: Vec<Map<String, Value>> = (0..12usize)
        .map(|i| {
            let jump_t = if i < 9 { 45.0 } else { 62.0 };
            let mild_t = if i < 9 { 45.0 } else { 55.0 };
            let mut m = Map::new();
            m.insert(
                "stat_device".to_string(),
                json!({"data": [
                    {"mac": jump_dev, "name": "closet-gw", "has_temperature": true, "general_temperature": jump_t},
                    {"mac": mild_rise_dev, "name": "desk-sw", "has_temperature": true, "general_temperature": mild_t}
                ]}),
            );
            m
        })
        .collect();
    let inputs: Vec<_> = snaps
        .iter()
        .enumerate()
        .map(|(i, r)| uniscope::series::SeriesInput {
            stamp: "t",
            integrity_hash: None,
            collected_at_ms: Some(NOW + i as u64 * HR),
            responses: r,
            fetches: &[],
        })
        .collect();
    let r_jump = uniscope::check::run_rules_over_log(&inputs, &rs);
    let jump_hits: Vec<_> = r_jump
        .findings
        .iter()
        .filter(|f| f.rule == "ap_health.device_temperature_elevated")
        .collect();
    assert_eq!(
        jump_hits.len(),
        1,
        "expected only the +17C thermal jump device to fire: {jump_hits:#?}"
    );
    assert!(
        matches!(&jump_hits[0].subject, uniscope::check::Subject::Device { mac, .. } if mac == jump_dev)
    );
    assert_eq!(jump_hits[0].severity, Severity::Warn);
    assert_eq!(jump_hits[0].confidence, Confidence::Medium);
    assert!(jump_hits[0].summary.contains("+17.0°C"));

    // 3. has_temperature: false / absent -> Indeterminate and NOT in rules_evaluated.
    let mut no_temp = Map::new();
    no_temp.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": cool_dev, "name": "sensorless-ap", "has_temperature": false, "general_temperature": 95.0}
        ]}),
    );
    let r_no_temp = run_rules(&no_temp, &rs, Some(NOW));
    assert!(
        !r_no_temp
            .rules_evaluated
            .contains("ap_health.device_temperature_elevated")
    );
    assert!(
        r_no_temp
            .indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.device_temperature_elevated"),
        "has_temperature=false must emit Indeterminate"
    );
}

#[test]
fn firmware_skew_same_model_vs_distinct_models_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();

    // 1. Two APs of one model running 6.0.1 and 8.8.14 -> Info/High;
    //    devices of other models (a switch on 7.1.26, a gateway on 4.1.13) -> NOT flagged.
    let mut skewed = Map::new();
    skewed.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": "02:00:00:00:d5:01", "name": "office-iw", "model": "APIW", "version": "6.0.1"},
            {"mac": "02:00:00:00:d5:02", "name": "bedroom-iw", "model": "APIW", "version": "8.8.14"},
            {"mac": "02:00:00:00:d5:03", "name": "core-sw", "model": "SW8P150", "version": "7.1.26"},
            {"mac": "02:00:00:00:d5:04", "name": "gateway", "model": "GWULTR", "version": "4.1.13"}
        ]}),
    );
    let r_skew = run_rules(&skewed, &rs, Some(NOW));
    assert!(r_skew.rules_evaluated.contains("governance.firmware_skew"));
    let hits: Vec<_> = r_skew
        .findings
        .iter()
        .filter(|f| f.rule == "governance.firmware_skew")
        .collect();
    assert_eq!(hits.len(), 1, "expected exactly 1 skew finding: {hits:#?}");
    assert_eq!(hits[0].sle, SleClass::Governance);
    assert_eq!(hits[0].severity, Severity::Info);
    assert_eq!(hits[0].confidence, Confidence::High);
    assert_eq!(
        hits[0].subject,
        uniscope::check::Subject::Site {
            scope: "firmware:APIW".to_string()
        }
    );
    assert!(hits[0].summary.contains("6.0.1") && hits[0].summary.contains("8.8.14"));

    // 2. Two devices with different models running different firmware -> clean!
    let mut diff_models = Map::new();
    diff_models.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": "02:00:00:00:d5:01", "name": "office-iw", "model": "APIW", "version": "6.0.1"},
            {"mac": "02:00:00:00:d5:03", "name": "core-sw", "model": "SW8P150", "version": "7.1.26"}
        ]}),
    );
    let r_diff = run_rules(&diff_models, &rs, Some(NOW));
    assert!(r_diff.rules_evaluated.contains("governance.firmware_skew"));
    assert!(
        !r_diff
            .findings
            .iter()
            .any(|f| f.rule == "governance.firmware_skew"),
        "different models running different firmware must stay clean"
    );

    // 3. Missing model/version -> Indeterminate and NOT in rules_evaluated.
    let mut missing = Map::new();
    missing.insert(
        "stat_device".to_string(),
        json!({"data": [
            {"mac": "02:00:00:00:d5:01", "name": "no-ver", "model": "APIW"},
            {"mac": "02:00:00:00:d5:02", "name": "no-model", "version": "6.0.1"}
        ]}),
    );
    let r_missing = run_rules(&missing, &rs, Some(NOW));
    assert!(
        !r_missing
            .rules_evaluated
            .contains("governance.firmware_skew")
    );
    assert!(
        r_missing
            .indeterminate
            .iter()
            .any(|i| i.rule == "governance.firmware_skew"),
        "missing model/version must emit Indeterminate"
    );
}

#[test]
fn wan_health_degraded_and_wan_event_health_controls_and_indeterminate() {
    let rs = Ruleset::embedded().unwrap();

    let health_snap =
        |wan_status: &str, avail: f64, www_lat: f64, www_drops: u64, wlan_disc: u64| {
            let mut m = Map::new();
            m.insert(
                "stat_health".to_string(),
                json!({"data": [
                    {
                        "subsystem": "wan",
                        "status": wan_status,
                        "num_disconnected": 0,
                        "uptime_stats": {"WAN": {"availability": avail}}
                    },
                    {
                        "subsystem": "www",
                        "status": "ok",
                        "latency": www_lat,
                        "drops": www_drops
                    },
                    {
                        "subsystem": "wlan",
                        "status": "ok",
                        "num_disconnected": wlan_disc
                    },
                    {
                        "subsystem": "lan",
                        "status": "ok",
                        "num_disconnected": 0
                    }
                ]}),
            );
            m
        };

    // 1. Clean control + single latency spike at 60 ms (< 2x = 100 ms) -> MUST stay clean!
    let c0 = health_snap("ok", 100.0, 18.0, 0, 0);
    let c1 = health_snap("ok", 100.0, 20.0, 1, 0);
    let c2 = health_snap("ok", 99.95, 60.0, 2, 0); // +2 drops (< 3), 1 spike at 60 ms (< 2x)
    let clean_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "c0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &c0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "c1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &c1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "c2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &c2,
            fetches: &[],
        },
    ];
    let r_clean = uniscope::check::run_rules_over_log(&clean_inputs, &rs);
    assert!(r_clean.rules_evaluated.contains("wan.health_degraded"));
    assert!(
        !r_clean
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"),
        "single 60ms spike (< 2x) and +2 drops must stay clean: {:#?}",
        r_clean.findings
    );

    // 2. Non-ok wan_status -> Warn.
    let bad_status = health_snap("error", 100.0, 15.0, 0, 0);
    let r_status = run_rules(&bad_status, &rs, Some(NOW));
    assert!(
        r_status
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"
                && f.severity == Severity::Warn
                && f.summary.contains("error")),
        "non-ok wan_status must fire Warn"
    );

    // 3. availability < 99.9% -> Warn.
    let low_avail = health_snap("ok", 99.4, 15.0, 0, 0);
    let r_avail = run_rules(&low_avail, &rs, Some(NOW));
    assert!(
        r_avail
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"
                && f.severity == Severity::Warn
                && f.summary.contains("99.40%")),
        "availability < 99.9% must fire Warn"
    );

    // 4. Sustained www.latency >= 50.0 across 3 clocked snapshots -> Warn.
    let l0 = health_snap("ok", 100.0, 52.0, 0, 0);
    let l1 = health_snap("ok", 100.0, 58.0, 0, 0);
    let l2 = health_snap("ok", 100.0, 55.0, 0, 0);
    let lat_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "l0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &l0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "l1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &l1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "l2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &l2,
            fetches: &[],
        },
    ];
    let r_lat = uniscope::check::run_rules_over_log(&lat_inputs, &rs);
    assert!(
        r_lat
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"
                && f.severity == Severity::Warn
                && f.summary
                    .contains("3 newest consecutive clocked snapshot(s)")),
        "sustained www.latency >= 50ms across 3 newest consecutive snapshots must fire Warn"
    );

    // 4b. Ancient non-consecutive WAN latency spikes (3 old spikes followed by normal newest)
    //     must stay QUIET.
    let l_norm = health_snap("ok", 100.0, 15.0, 0, 0);
    let ancient_lat_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "l0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &l0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "l1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &l1,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "l2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &l2,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "l3",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 3 * HR),
            responses: &l_norm,
            fetches: &[],
        },
    ];
    let r_ancient = uniscope::check::run_rules_over_log(&ancient_lat_inputs, &rs);
    assert!(
        !r_ancient
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"),
        "ancient non-consecutive WAN latency spikes followed by normal newest must stay quiet: {:#?}",
        r_ancient.findings
    );

    // 4c. Newest snapshot missing stat_health (or empty data: []) must emit Indeterminate
    //     even when an older snapshot had stat_health.
    let mut empty_health_snap = Map::new();
    empty_health_snap.insert("stat_health".to_string(), json!({"data": []}));
    let missing_newest_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "old-ok",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &bad_status,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "newest-empty",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &empty_health_snap,
            fetches: &[],
        },
    ];
    let r_missing_newest = uniscope::check::run_rules_over_log(&missing_newest_inputs, &rs);
    assert!(
        !r_missing_newest
            .rules_evaluated
            .contains("wan.health_degraded"),
        "missing/empty newest stat_health must not mark wan.health_degraded evaluated"
    );
    assert!(
        r_missing_newest
            .indeterminate
            .iter()
            .any(|i| i.rule == "wan.health_degraded" && i.reason.contains("newest snapshot")),
        "missing/empty newest stat_health must emit Indeterminate: {:#?}",
        r_missing_newest.indeterminate
    );
    assert!(
        !r_missing_newest
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"),
        "older snapshot must not be silently treated as current WAN health"
    );

    // 5. www.drops delta +3 -> Warn.
    let d0 = health_snap("ok", 100.0, 15.0, 10, 0);
    let d1 = health_snap("ok", 100.0, 15.0, 13, 0);
    let drops_inputs = vec![
        uniscope::series::SeriesInput {
            stamp: "d0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &d0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "d1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &d1,
            fetches: &[],
        },
    ];
    let r_drops = uniscope::check::run_rules_over_log(&drops_inputs, &rs);
    assert!(
        r_drops
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"
                && f.severity == Severity::Warn
                && f.summary.contains("+3")),
        "www.drops delta +3 must fire Warn"
    );

    // 6. num_disconnected > 0 -> Warn.
    let disc = health_snap("ok", 100.0, 15.0, 0, 1);
    let r_disc = run_rules(&disc, &rs, Some(NOW));
    assert!(
        r_disc
            .findings
            .iter()
            .any(|f| f.rule == "wan.health_degraded"
                && f.severity == Severity::Warn
                && f.summary.contains("wlan=1")),
        "num_disconnected > 0 must fire Warn"
    );

    // 7. Absent stat_health -> Indeterminate and NOT in rules_evaluated.
    let r_empty = run_rules(&Map::new(), &rs, Some(NOW));
    assert!(!r_empty.rules_evaluated.contains("wan.health_degraded"));
    assert!(
        r_empty
            .indeterminate
            .iter()
            .any(|i| i.rule == "wan.health_degraded" && i.reason.contains("stat/health"))
    );

    // 8. wan_event_health: 1 NETWORK_WAN_FAILED_2 -> Warn; 2 ISP_PACKET_LOSS_2 -> Warn;
    //    1 ISP_PACKET_LOSS_2 alone -> clean; None -> Indeterminate.
    let make_wan_ev = |id: &str, ts: u64, key: &str| uniscope::events::StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: Some(NOW),
        id: id.to_string(),
        ts_ms: ts,
        record: json!({"id": id, "timestamp": ts, "key": key}),
    };

    let s_fail = uniscope::events::FilteredEventStream {
        events: vec![make_wan_ev("wf1", NOW - HR, "NETWORK_WAN_FAILED_2")],
        gaps: 0,
        anomalies: 0,
    };
    let mut rep_fail = uniscope::check::CheckReport::default();
    uniscope::check::wan_event_health(&mut rep_fail, Some(&s_fail));
    assert_eq!(rep_fail.findings.len(), 1);
    assert_eq!(rep_fail.findings[0].severity, Severity::Warn);
    assert!(rep_fail.findings[0].summary.contains("NETWORK_WAN_FAILED"));

    let s_loss2 = uniscope::events::FilteredEventStream {
        events: vec![
            make_wan_ev("pl1", NOW - 2 * HR, "ISP_PACKET_LOSS_2"),
            make_wan_ev("pl2", NOW - HR, "ISP_PACKET_LOSS_2"),
        ],
        gaps: 0,
        anomalies: 0,
    };
    let mut rep_loss2 = uniscope::check::CheckReport::default();
    uniscope::check::wan_event_health(&mut rep_loss2, Some(&s_loss2));
    assert_eq!(rep_loss2.findings.len(), 1);
    assert_eq!(rep_loss2.findings[0].severity, Severity::Warn);
    assert!(rep_loss2.findings[0].summary.contains("ISP_PACKET_LOSS"));

    let s_loss1 = uniscope::events::FilteredEventStream {
        events: vec![make_wan_ev("pl1", NOW - HR, "ISP_PACKET_LOSS_2")],
        gaps: 0,
        anomalies: 0,
    };
    let mut rep_loss1 = uniscope::check::CheckReport::default();
    uniscope::check::wan_event_health(&mut rep_loss1, Some(&s_loss1));
    assert!(
        rep_loss1.findings.is_empty(),
        "single ISP_PACKET_LOSS_2 alone must stay clean: {:#?}",
        rep_loss1.findings
    );

    let mut rep_none = uniscope::check::CheckReport::default();
    uniscope::check::wan_event_health(&mut rep_none, None);
    assert!(
        rep_none
            .indeterminate
            .iter()
            .any(|i| i.rule == "wan.health_degraded")
    );
}

#[test]
fn unifi_11x_dead_hourly_surface_rule_3a_disclosure_in_indeterminate_and_findings() {
    let rs = Ruleset::embedded().unwrap();
    let ap_mac = "02:00:00:00:d6:01";
    let cli_mac = "02:00:00:00:d6:02";

    let empty_hourly_fetches = vec![
        uniscope::log::FetchRecord {
            endpoint: "report_hourly_ap".to_string(),
            method: "POST".to_string(),
            path: "/stat/report/hourly.ap".to_string(),
            outcome: uniscope::log::FetchOutcome::Ok {
                envelope: "data".to_string(),
                rows: Some(0),
            },
            latency_ms: Some(12),
            fetched_at_ms: Some(NOW),
        },
        uniscope::log::FetchRecord {
            endpoint: "report_hourly_user".to_string(),
            method: "POST".to_string(),
            path: "/stat/report/hourly.user".to_string(),
            outcome: uniscope::log::FetchOutcome::Ok {
                envelope: "data".to_string(),
                rows: Some(0),
            },
            latency_ms: Some(12),
            fetched_at_ms: Some(NOW),
        },
    ];

    let empty_hourly_resp = || {
        let mut m = Map::new();
        m.insert("report_hourly_ap".to_string(), json!({"data": []}));
        m.insert("report_hourly_user".to_string(), json!({"data": []}));
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": ap_mac, "name": "living-ap"}]}),
        );
        m.insert(
            "stat_sta".to_string(),
            json!({"data": [{"mac": cli_mac, "name": "sensor-1", "is_wired": false}]}),
        );
        m
    };

    // Case A: 3 consecutive newest snapshots return HTTP 200 with 0 rows while
    // stat_device / stat_sta are non-empty, and 0 usable buckets exist -> BOTH
    // Indeterminate reasons must disclose the HTTP 200 0-row streak and name
    // the live snapshot-sampled alternatives.
    let e0 = empty_hourly_resp();
    let e1 = empty_hourly_resp();
    let e2 = empty_hourly_resp();
    let three_empty = vec![
        uniscope::series::SeriesInput {
            stamp: "e0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &e0,
            fetches: &empty_hourly_fetches,
        },
        uniscope::series::SeriesInput {
            stamp: "e1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &e1,
            fetches: &empty_hourly_fetches,
        },
        uniscope::series::SeriesInput {
            stamp: "e2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &e2,
            fetches: &empty_hourly_fetches,
        },
    ];
    let r_empty = uniscope::check::run_rules_over_log(&three_empty, &rs);
    let ap_indet = r_empty
        .indeterminate
        .iter()
        .find(|i| i.rule == "capacity.ap_retry_share")
        .expect("capacity.ap_retry_share must emit Indeterminate");
    assert!(
        ap_indet.reason.contains("3 consecutive snapshot(s)")
            && ap_indet.reason.contains("HTTP 200 with 0 rows")
            && ap_indet
                .reason
                .contains("capacity.radio_tx_retry_sustained"),
        "AP retry Indeterminate must disclose 11.x dead-hourly streak and live alternative: {}",
        ap_indet.reason
    );
    let sig_indet = r_empty
        .indeterminate
        .iter()
        .find(|i| i.rule == "coverage.client_signal_sustained")
        .expect("coverage.client_signal_sustained must emit Indeterminate");
    assert!(
        sig_indet.reason.contains("3 consecutive snapshot(s)")
            && sig_indet.reason.contains("HTTP 200 with 0 rows")
            && sig_indet.reason.contains("client.ap_signal_dbm")
            && sig_indet
                .reason
                .contains("throughput.client_tx_retry_sustained")
            && sig_indet.reason.contains("inspect clients"),
        "Client signal Indeterminate must disclose 11.x dead-hourly streak and live alternatives: {}",
        sig_indet.reason
    );

    // Anti-acceptance: only 2 consecutive empty snapshots must NOT trigger the 11.x disclosure.
    let two_empty = &three_empty[1..];
    let r_two = uniscope::check::run_rules_over_log(two_empty, &rs);
    for rule in [
        "capacity.ap_retry_share",
        "coverage.client_signal_sustained",
    ] {
        let indet = r_two
            .indeterminate
            .iter()
            .find(|i| i.rule == rule)
            .unwrap_or_else(|| panic!("{rule} must still emit Indeterminate on 2 empty snaps"));
        assert!(
            !indet.reason.contains("HTTP 200 with 0 rows"),
            "2 consecutive empty snapshots (< 3) must not fire the 11.x streak disclosure: {}",
            indet.reason
        );
    }

    // Case B: An older snapshot carried 6 settled failing buckets, followed by
    // 3 newest snapshots with HTTP 200 + rows=0 while stat_device/stat_sta have
    // active rows -> BOTH findings fire AND attach `"recent empty hourly surface"`
    // evidence disclosing the HTTP 200 zero-row streak and live alternatives.
    let mut older_resp = empty_hourly_resp();
    let ap_rows: Vec<Value> = (0..6u64)
        .map(|i| {
            json!({
                "ap": ap_mac,
                "time": NOW - (10 - i) * HR,
                "wifi_tx_attempts": 1000.0,
                "tx_retries": 250.0
            })
        })
        .collect();
    let user_rows: Vec<Value> = (0..6u64)
        .map(|i| {
            json!({
                "user": cli_mac,
                "time": NOW - (10 - i) * HR,
                "signal": -78.0,
                "satisfaction": 90.0
            })
        })
        .collect();
    older_resp.insert("report_hourly_ap".to_string(), json!({"data": ap_rows}));
    older_resp.insert("report_hourly_user".to_string(), json!({"data": user_rows}));

    let mut with_older = vec![uniscope::series::SeriesInput {
        stamp: "older",
        integrity_hash: None,
        collected_at_ms: Some(NOW - HR),
        responses: &older_resp,
        fetches: &[],
    }];
    with_older.extend(three_empty);

    let r_mixed = uniscope::check::run_rules_over_log(&with_older, &rs);
    let ap_finding = r_mixed
        .findings
        .iter()
        .find(|f| f.rule == "capacity.ap_retry_share")
        .expect("older settled AP retry buckets must still fire");
    assert!(
        ap_finding.evidence().iter().any(|e| {
            e.name == "recent empty hourly surface"
                && e.value.contains("3 consecutive snapshot(s)")
                && e.value.contains("HTTP 200 with 0 rows")
                && e.value.contains("capacity.radio_tx_retry_sustained")
        }),
        "AP retry finding must attach 11.x dead-hourly evidence: {:#?}",
        ap_finding.evidence()
    );

    let sig_finding = r_mixed
        .findings
        .iter()
        .find(|f| f.rule == "coverage.client_signal_sustained")
        .expect("older settled client signal buckets must still fire");
    assert!(
        sig_finding.evidence().iter().any(|e| {
            e.name == "recent empty hourly surface"
                && e.value.contains("3 consecutive snapshot(s)")
                && e.value.contains("HTTP 200 with 0 rows")
                && e.value.contains("client.ap_signal_dbm")
                && e.value.contains("throughput.client_tx_retry_sustained")
                && e.value.contains("inspect clients")
        }),
        "Client signal finding must attach 11.x dead-hourly evidence: {:#?}",
        sig_finding.evidence()
    );

    // Case C (anti-acceptance): 3 consecutive HTTP 200 zero-row hourly fetches
    // when stat_device/stat_sta are ALSO empty must NOT trigger the 11.x
    // dead-surface disclosure (empty controller, not dead hourly endpoint).
    let idle_resp = || {
        let mut m = Map::new();
        m.insert("stat_device".to_string(), json!({"data": []}));
        m.insert("stat_sta".to_string(), json!({"data": []}));
        m.insert("report_hourly_ap".to_string(), json!({"data": []}));
        m.insert("report_hourly_user".to_string(), json!({"data": []}));
        m
    };
    let (i0, i1, i2) = (idle_resp(), idle_resp(), idle_resp());
    let three_idle = vec![
        uniscope::series::SeriesInput {
            stamp: "i0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &i0,
            fetches: &empty_hourly_fetches,
        },
        uniscope::series::SeriesInput {
            stamp: "i1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &i1,
            fetches: &empty_hourly_fetches,
        },
        uniscope::series::SeriesInput {
            stamp: "i2",
            integrity_hash: None,
            collected_at_ms: Some(NOW + 2 * HR),
            responses: &i2,
            fetches: &empty_hourly_fetches,
        },
    ];
    let r_idle = uniscope::check::run_rules_over_log(&three_idle, &rs);
    for rule in [
        "capacity.ap_retry_share",
        "coverage.client_signal_sustained",
    ] {
        let indet = r_idle
            .indeterminate
            .iter()
            .find(|i| i.rule == rule)
            .unwrap_or_else(|| panic!("{rule} must emit Indeterminate when surfaces are empty"));
        assert!(
            !indet.reason.contains("HTTP 200 with 0 rows"),
            "empty active surface must NOT trigger 11.x dead-hourly disclosure: {}",
            indet.reason
        );
    }

    // Rule 3 preservation: absent subsystem num_disconnected renders "absent", never "0",
    // and port_table rows with all error/flap/STP telemetry absent stay Indeterminate.
    let mut partial_health = Map::new();
    partial_health.insert(
        "stat_health".to_string(),
        json!({"data": [{"subsystem": "wlan", "status": "ok", "num_disconnected": 2}]}),
    );
    let r_ph = run_rules(&partial_health, &rs, Some(NOW));
    let wan_f = r_ph
        .findings
        .iter()
        .find(|f| f.rule == "wan.health_degraded")
        .expect("wlan num_disconnected=2 must fire wan.health_degraded");
    assert!(
        wan_f.summary.contains("wan=absent, lan=absent, wlan=2"),
        "absent subsystem num_disconnected must render 'absent' rather than 0: {}",
        wan_f.summary
    );

    let blank_port_snap = || {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": ap_mac, "uptime": 1000, "port_table": [{"port_idx": 1, "up": true}]}]}),
        );
        m
    };
    let (bp0, bp1) = (blank_port_snap(), blank_port_snap());
    let bp_inputs = [
        uniscope::series::SeriesInput {
            stamp: "bp0",
            integrity_hash: None,
            collected_at_ms: Some(NOW),
            responses: &bp0,
            fetches: &[],
        },
        uniscope::series::SeriesInput {
            stamp: "bp1",
            integrity_hash: None,
            collected_at_ms: Some(NOW + HR),
            responses: &bp1,
            fetches: &[],
        },
    ];
    let r_bp = uniscope::check::run_rules_over_log(&bp_inputs, &rs);
    assert!(
        !r_bp
            .rules_evaluated
            .contains("ap_health.port_errors_or_flaps_climbing"),
        "all-absent port telemetry must not mark port_errors_or_flaps_climbing evaluated"
    );
    assert!(
        r_bp.indeterminate
            .iter()
            .any(|i| i.rule == "ap_health.port_errors_or_flaps_climbing"),
        "all-absent port telemetry must emit Indeterminate"
    );
}
