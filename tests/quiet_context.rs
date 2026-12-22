//! The operator's own rules — what to stay quiet about, and what they
//! know that the controller cannot express.
//!
//! Payloads here are SYNTHETIC but shaped from the real 2026-08-30 console-PUT
//! capture (rule 8: illustrative, labeled). The device MAC and field names are
//! the live ones so a reader can match them against the corpus.

use std::fs;
use std::path::PathBuf;

use serde_json::{Map, Value, json};
use uniscope::attribute::{
    AttributedChange, Attribution, Corroboration, EventEvidence, Window, apply_operator_rules,
    attribute, render_human_with,
};
use uniscope::check::{CheckReport, Severity, actionable, apply_context};
use uniscope::diff::{ChangeEvent, DiffAnchor};
use uniscope::quiet::{QuietVerdict, change_subject, date_of_ms, quiet_verdict};
use uniscope::ruleset::Ruleset;

mod common;

const MAC: &str = "02:00:00:00:79:3e";
/// 2026-08-30T04:32:49.856Z — the console write's recorded instant.
const AUG_30: u64 = 1_788_064_369_856;

fn scratch(label: &str) -> PathBuf {
    common::unique_scratch(label)
}

fn ruleset_from(body: &str) -> (Ruleset, PathBuf) {
    let dir = scratch("rs");
    let path = dir.join("config.toml");
    fs::write(&path, body).unwrap();
    (Ruleset::load(Some(&path)).expect("overlay must load"), dir)
}

/// Test-local wrapper: the tally is a real output of `quiet_verdict` (it drives
/// the zero-match report), but most tests here are about the verdict itself.
fn verdict_of(subject: &str, rs: &Ruleset, date: (u32, u8, u8)) -> QuietVerdict {
    let mut tally = vec![0usize; rs.quiet.len()];
    quiet_verdict(subject, rs, date, &mut tally)
}

fn change(path: &str) -> ChangeEvent {
    ChangeEvent {
        surface: "stat_device".to_string(),
        entity: Some("Switch A".to_string()),
        entity_key: None,
        path: path.to_string(),
        from: Some(json!(0)),
        to: Some(json!(1)),
    }
}

fn attributed(paths: &[&str]) -> Vec<AttributedChange> {
    attribute(
        paths.iter().map(|p| change(p)).collect(),
        &[],
        &EventEvidence {
            all_feed: vec![],
            admin_activity: vec![],
            device_alert: vec![],
            admin_activity_synced_at_ms: None,
            all_feed_synced_at_ms: None,
            all_feed_anomalies: 0,
            admin_activity_anomalies: 0,
        },
        Window {
            start_ms: AUG_30 - 60_000,
            end_ms: AUG_30 + 60_000,
        },
    )
}

fn report_of(changes: Vec<AttributedChange>) -> uniscope::attribute::AttributedDiffReport {
    uniscope::attribute::AttributedDiffReport {
        schema: uniscope::diff::DIFF_SCHEMA,
        baseline: DiffAnchor {
            stamp: "2026-08-30T04-27-24Z".into(),
            integrity_hash: "aaa".into(),
            collected_at_ms: Some(AUG_30 - 60_000),
        },
        target: DiffAnchor {
            stamp: "2026-08-30T04-33-31Z".into(),
            integrity_hash: "bbb".into(),
            collected_at_ms: Some(AUG_30),
        },
        changes,
        surface_notes: vec![],
    }
}

/// The subject a rule matches is the same string the report PRINTS, so a mute
/// can be written by copying a line out of the output. If these ever diverge,
/// the config file becomes a guessing game.
#[test]
fn the_match_target_is_the_printed_subject() {
    assert_eq!(
        change_subject(&change("led_override")),
        "stat_device[Switch A].led_override"
    );
}

#[test]
fn last_match_wins_so_a_narrow_rule_can_unmute_a_broad_one() {
    let (rs, dir) = ruleset_from(
        r#"
[[quiet]]
match = "stat_device[*].*"
why = "device object churns"

[[quiet]]
match = "stat_device[*].channel"
quiet = false
why = "channel is why I installed this"
"#,
    );
    let date = date_of_ms(AUG_30);
    assert!(verdict_of("stat_device[Switch A].led_override", &rs, date).quiet);
    let loud = verdict_of("stat_device[Switch A].channel", &rs, date);
    assert!(!loud.quiet, "the narrower later rule must win");
    assert_eq!(loud.why.as_deref(), Some("channel is why I installed this"));
    fs::remove_dir_all(&dir).ok();
}

/// Our defaults come first, so an operator never has to restate them to get the
/// last word.
///
/// Built from two explicit layers, because the SHIPPED file has zero
/// `[[quiet]]` rules and comparing against it could not fail. The ORDER is
/// checked, which is the thing last-match-wins depends on.
#[test]
fn operator_rules_are_evaluated_after_the_shipped_ones() {
    let base = Ruleset::embedded().unwrap();
    let (rs, dir) = ruleset_from(
        r#"
[[quiet]]
match = "stat_device[*].*"
why = "broad"

[[quiet]]
match = "stat_device[*].name"
quiet = false
why = "narrow, and it must win"
"#,
    );
    assert_eq!(
        rs.quiet.len(),
        base.quiet.len() + 2,
        "overlay rules must be appended, not merged or replaced"
    );
    let tail: Vec<&str> = rs
        .quiet
        .iter()
        .rev()
        .take(2)
        .map(|r| r.match_.as_str())
        .collect();
    assert_eq!(
        tail,
        vec!["stat_device[*].name", "stat_device[*].name"]
            .into_iter()
            .take(1)
            .chain(std::iter::once("stat_device[*].*"))
            .collect::<Vec<_>>(),
        "the operator's rules must sit last, in the order they wrote them"
    );
    // ...and the ordering has the consequence it exists for.
    let date = date_of_ms(AUG_30);
    assert!(verdict_of("stat_device[Switch A].led_override", &rs, date).quiet);
    assert!(!verdict_of("stat_device[Switch A].name", &rs, date).quiet);
    fs::remove_dir_all(&dir).ok();
}

/// Expiry is judged against the SNAPSHOT, not the wall clock. Otherwise a diff
/// over archived artifacts changes its answer as the calendar moves, which
/// would make the log stop being the product.
#[test]
fn expiry_is_measured_against_the_snapshot_not_today() {
    let (rs, dir) = ruleset_from(
        "[[quiet]]\nmatch = \"stat_device[*].led_override*\"\nwhy = \"panel churn\"\nexpires = \"2026-08-29\"\n",
    );
    // The snapshot is 2026-08-30: one day past the expiry, so LOUD again...
    let after = verdict_of(
        "stat_device[Switch A].led_override",
        &rs,
        date_of_ms(AUG_30),
    );
    assert!(!after.quiet, "an expired mute must stop muting");
    assert_eq!(
        after.expired.as_deref(),
        Some("2026-08-29"),
        "and must SAY it expired, or the change looks like new drift"
    );
    // ...while an older snapshot, still inside the mute, stays quiet. Same
    // ruleset, same subject, different artifact: this is the determinism claim.
    let before = verdict_of(
        "stat_device[Switch A].led_override",
        &rs,
        date_of_ms(AUG_30 - 3 * 86_400_000),
    );
    assert!(
        before.quiet,
        "a snapshot before the expiry must still be muted"
    );
    assert!(before.expired.is_none());
    fs::remove_dir_all(&dir).ok();
}

/// THE LOAD-BEARING TEST OF THIS INCREMENT. Silencing suppresses REPORTING and
/// nothing else. If muting could keep a change out of the drift hash or the
/// raw log, the config file would become a way to make the network's history
/// wrong, and every other guarantee in this project would be worth less.
#[test]
fn a_muted_change_is_still_hashed_still_logged_and_still_in_json() {
    let (rs, dir) = ruleset_from("[[quiet]]\nmatch = \"stat_device[*].led_override*\"\n");

    // 1. The drift hash does not consult quiet rules at all: it is computed
    //    from the config projection, which is classification-only.
    let responses = |v: i64| -> Map<String, Value> {
        let mut m = Map::new();
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": MAC, "name": "Switch A", "led_override": v}]}),
        );
        m
    };
    let hash_of =
        |v: i64| uniscope::log::drift_hash(&uniscope::log::config_projection(&responses(v), &rs));
    let h_before = hash_of(0);
    let h_after = hash_of(1);
    assert_ne!(
        h_before, h_after,
        "a muted field changed and the drift hash did not move — muting has \
         reached the record itself"
    );
    // Control: the hash must also be STABLE, or the assertion above passes for
    // the wrong reason.
    assert_eq!(h_before, hash_of(0));

    // 2. The change survives into the report and is marked, not dropped.
    let mut changes = attributed(&["led_override", "name"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    assert_eq!(changes.len(), 2, "a muted change must not be deleted");
    let muted = changes
        .iter()
        .find(|c| c.change.path == "led_override")
        .unwrap();
    assert!(muted.quiet);
    assert!(
        !changes
            .iter()
            .find(|c| c.change.path == "name")
            .unwrap()
            .quiet
    );

    // 3. JSON always carries it, with the marker, so a machine consumer sees
    //    everything and decides for itself.
    let report = report_of(changes);
    let json = serde_json::to_string(&report).unwrap();
    assert!(
        json.contains("led_override"),
        "muted change missing from JSON"
    );
    assert!(json.contains("\"quiet\":true"));
    fs::remove_dir_all(&dir).ok();
}

/// A mute hides the change from a person, but the FACT that something is
/// hidden is never hidden. This is the whole substitute for the
/// "you silenced something important" warning that was deliberately cut (see
/// src/quiet.rs) — the count costs one line and cannot go stale, where a table
/// of consequential fields would need maintaining forever.
#[test]
fn the_count_of_muted_changes_is_always_visible() {
    let (rs, dir) = ruleset_from("[[quiet]]\nmatch = \"stat_device[*].led_override*\"\n");
    let mut changes = attributed(&["led_override", "led_override_color", "name"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    let report = report_of(changes);

    let default_view = render_human_with(&report, false);
    assert!(
        default_view.contains("3 config change(s) — 1 shown, 2 quiet"),
        "default view must state how many were suppressed:\n{default_view}"
    );
    assert!(!default_view.contains("led_override_color"));
    assert!(default_view.contains("name"));

    let all_view = render_human_with(&report, true);
    assert!(all_view.contains("led_override_color"), "--all must reveal");
    assert!(all_view.contains("3 config change(s) — all shown, 2 quiet"));
    fs::remove_dir_all(&dir).ok();
}

/// The operator's reason travels with the mute. A silenced change whose reason
/// nobody recorded is a mute you cannot audit six months later, which is how
/// mute lists become permanent blindness.
#[test]
fn the_operators_reason_is_echoed_where_the_mute_applies() {
    let (rs, dir) = ruleset_from(
        "[[quiet]]\nmatch = \"stat_device[*].led_override*\"\nwhy = \"LEDs churn when anyone opens the panel\"\n",
    );
    let mut changes = attributed(&["led_override"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    let view = render_human_with(&report_of(changes), true);
    assert!(
        view.contains("quiet by your rule: LEDs churn when anyone opens the panel"),
        "{view}"
    );
    fs::remove_dir_all(&dir).ok();
}

/// `[[context]]` on a change: the operator can key on the entity alone, which
/// is what they will actually reach for.
#[test]
fn context_reaches_changes_by_entity_without_spelling_out_a_path() {
    let (rs, dir) = ruleset_from(
        "[[context]]\nmatch = \"Switch A\"\ntext = \"Switch feeds the office run; PoE budget is tight.\"\n",
    );
    let mut changes = attributed(&["led_override"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    assert_eq!(
        changes[0].context.as_deref(),
        Some("Switch feeds the office run; PoE budget is tight.")
    );
    let view = render_human_with(&report_of(changes), false);
    assert!(
        view.contains("you noted: Switch feeds the office run"),
        "{view}"
    );
    fs::remove_dir_all(&dir).ok();
}

/// `accepted` subtracts from the NAG, never from the RECORD. The finding still
/// prints at full severity; it stops driving the exit code. This is the
/// difference between an instrument and a nag, and it is the one place the tool
/// takes the operator's word over its own rule.
#[test]
fn accepted_context_silences_the_exit_code_but_not_the_finding() {
    let (rs, dir) = ruleset_from(
        "[[context]]\nmatch = \"02:00:00:00:03:93\"\ntext = \"Mesh child, wireless backhaul is deliberate.\"\naccepted = true\n",
    );
    // A PINNED radio operating somewhere else — `governance.channel_not_in_effect`,
    // the warn-or-above rule. (`channel_auto` is INFO by design, so it cannot
    // exercise the exit-code path; the vacuity guard below checks that.)
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "02:00:00:00:03:93",
            "name": "AP Mesh",
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 100, "ht": 40}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 44}]
        }]}),
    );
    let mut report: CheckReport = uniscope::check::run_rules(
        &responses,
        &Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let warn_before = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warn)
        .count();
    assert!(
        warn_before > 0,
        "fixture must produce a warn-or-above finding or this test proves nothing"
    );
    assert_eq!(actionable(&report), warn_before);

    apply_context(&mut report, &rs);

    // Severity is untouched...
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Warn)
            .count(),
        warn_before,
        "accepting a finding must not downgrade it"
    );
    // ...the note is attached...
    assert!(report.findings.iter().any(|f| {
        f.context
            .as_deref()
            .is_some_and(|c| c.contains("wireless backhaul is deliberate"))
    }));
    // ...and only the exit-code population shrinks.
    assert_eq!(
        actionable(&report),
        0,
        "accepted findings must stop driving the exit code"
    );
    let view = uniscope::check::render_human(&report);
    assert!(
        view.contains("accepted by you — reported, not counted"),
        "{view}"
    );
    fs::remove_dir_all(&dir).ok();
}

#[test]
fn rule_scoped_context_accepts_only_matching_rule_and_rejects_unknown_rule_typos() {
    let dir = common::unique_scratch("context_rule_scope");
    std::fs::create_dir_all(&dir).unwrap();

    // 1. Typo in `rule = ...` fails closed at config load (Rule 2a).
    let bad_path = dir.join("bad.toml");
    std::fs::write(
        &bad_path,
        r#"
[[context]]
match = "02:00:00:00:aa:01"
rule  = "ap_health.uplink_sped_typo"
accepted = true
"#,
    )
    .unwrap();
    let err = Ruleset::load(Some(&bad_path)).unwrap_err().to_string();
    assert!(err.contains("uplink_sped_typo"), "{err}");

    // 2. Valid `rule = "ap_health.uplink_speed_below_max"` accepts ONLY that rule on the AP,
    //    leaving a concurrent `governance.channel_not_in_effect` warning on the SAME AP unaccepted
    //    so real faults still drive the exit code!
    let ok_path = dir.join("scoped.toml");
    std::fs::write(
        &ok_path,
        r#"
[[context]]
match = "02:00:00:00:aa:01"
rule  = "ap_health.uplink_speed_below_max"
text  = "Fed by 1GbE US-8-150W PoE switch; 1000 Mbps uplink ceiling is expected."
accepted = true
"#,
    )
    .unwrap();
    let rs = Ruleset::load(Some(&ok_path)).unwrap();

    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        serde_json::json!({"data": [{
            "mac": "02:00:00:00:aa:01",
            "name": "Hallway U7",
            "uplink": {"type": "wire", "up": true, "speed": 1000, "max_speed": 2500},
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44, "ht": 80}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 149, "bw": 80}]
        }]}),
    );
    let mut report = uniscope::check::run_rules(&responses, &rs, Some(1_000_000));
    apply_context(&mut report, &rs);

    let uplink_f = report
        .findings
        .iter()
        .find(|f| f.rule == "ap_health.uplink_speed_below_max")
        .expect("uplink_speed_below_max must fire");
    assert!(uplink_f.accepted, "scoped rule must be accepted");
    assert!(
        uplink_f
            .context
            .as_deref()
            .is_some_and(|c| c.contains("1GbE US-8-150W")),
        "{uplink_f:#?}"
    );

    let ch_f = report
        .findings
        .iter()
        .find(|f| f.rule == "governance.channel_not_in_effect")
        .expect("channel_not_in_effect must also fire on same AP");
    assert!(
        !ch_f.accepted && ch_f.context.is_none(),
        "unrelated warning on same AP must NOT be silenced by rule-scoped context: {ch_f:#?}"
    );
    assert_eq!(
        actionable(&report),
        1,
        "unaccepted channel_not_in_effect must still drive exit code 1"
    );

    // 3. Rule-scoped `[[context]]` does NOT bleed onto `diff` config changes.
    let mut changes = attributed(&["name"]);
    changes[0].change.entity = Some("Hallway U7".to_string());
    changes[0].change.entity_key = Some("02:00:00:00:aa:01".to_string());
    apply_operator_rules(&mut changes, &rs, AUG_30);
    assert!(
        changes[0].context.is_none(),
        "rule-scoped context bled onto diff change"
    );

    fs::remove_dir_all(&dir).ok();
}

/// Negative control for quiet and context: with no rules written, nothing is
/// quiet, nothing is accepted, and nothing is annotated. If this ever fails,
/// the shipped default has grown an opinion about someone's network.
#[test]
fn zero_config_means_zero_suppression() {
    let rs = Ruleset::embedded().unwrap();
    let mut changes = attributed(&["led_override", "name", "channel"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    assert!(changes.iter().all(|c| !c.quiet));
    assert!(changes.iter().all(|c| c.context.is_none()));
    assert!(changes.iter().all(|c| c.mute_expired.is_none()));
    let view = render_human_with(&report_of(changes), false);
    assert!(view.contains("3 config change(s)\n"), "{view}");
    assert!(!view.contains("quiet"), "{view}");
}

/// A change with no entity must not become unmatchable — it still needs a
/// stable subject string, or a whole class of changes silently cannot be muted.
#[test]
fn an_entityless_change_still_has_a_subject() {
    let c = ChangeEvent {
        surface: "get_setting".to_string(),
        entity: None,
        entity_key: None,
        path: "radio_ai.enabled".to_string(),
        from: Some(json!(true)),
        to: Some(json!(false)),
    };
    assert_eq!(change_subject(&c), "get_setting.radio_ai.enabled");
    let (rs, dir) = ruleset_from("[[quiet]]\nmatch = \"get_setting.radio_ai.*\"\n");
    assert!(verdict_of(&change_subject(&c), &rs, date_of_ms(AUG_30)).quiet);
    fs::remove_dir_all(&dir).ok();
}

/// Attribution must be untouched by presentation. A muted change is still
/// classified, still corroborated, still flagged `unlogged` if it is —
/// otherwise a mute could launder an unattributed change into a clean report.
#[test]
fn muting_does_not_alter_attribution_or_the_unlogged_flag() {
    let (rs, dir) = ruleset_from("[[quiet]]\nmatch = \"stat_device[*].*\"\n");
    let mut changes = attributed(&["led_override"]);
    // Compare the VALUES, not a `matches!` boolean. `Corroboration` derives
    // PartialEq, and a boolean would compare equal for two DIFFERENT
    // non-matching variants.
    let before = (
        changes[0].attribution.clone(),
        changes[0].unlogged,
        changes[0].corroboration.clone(),
    );
    apply_operator_rules(&mut changes, &rs, AUG_30);
    assert!(changes[0].quiet);
    assert!(matches!(changes[0].attribution, Attribution::Unattributed));
    assert_eq!(changes[0].unlogged, before.1);
    assert_eq!(changes[0].corroboration, before.2);
    // Vacuity guard: pin WHICH verdict this fixture produces, so the equality
    // above cannot quietly start comparing two copies of something unintended.
    assert!(
        matches!(before.2, Corroboration::EventsUnavailable { .. }),
        "fixture no longer produces the verdict this test was written around: {:?}",
        before.2
    );
    fs::remove_dir_all(&dir).ok();
}

/// An annotation printed under every field change on the same device is
/// wallpaper. Measured on the real 11-change console-PUT report: six identical
/// "you noted" lines for one switch. Once per subject, then it stays useful.
#[test]
fn context_prints_once_per_subject_not_once_per_field() {
    let (rs, dir) =
        ruleset_from("[[context]]\nmatch = \"Switch A\"\ntext = \"PoE budget is tight.\"\n");
    let mut changes = attributed(&["led_override", "name", "snmp_contact"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    // Every change still CARRIES it — a machine consumer reading JSON should
    // not have to reconstruct which change the note belonged to.
    assert!(changes.iter().all(|c| c.context.is_some()));
    // ...the human render says it once.
    let view = render_human_with(&report_of(changes), false);
    assert_eq!(
        view.matches("you noted:").count(),
        1,
        "expected one note for one subject:\n{view}"
    );
    fs::remove_dir_all(&dir).ok();
}

/// The subject a rule matches must be the string the report
/// PRINTS, character for character, so a rule can be written by copying a line
/// out of the output.
///
/// If the report printed `stat_device [Switch A]` (with a space) on one line
/// and `led_override` on the next, the string a rule needs would appear
/// NOWHERE in the human or JSON output, and rules an operator would
/// reasonably write — `led_override*`, `stat_device [*].snmp_*` — would
/// produce output byte-identical to no config file.
#[test]
fn the_printed_headline_is_exactly_the_matchable_subject() {
    let rs = Ruleset::embedded().unwrap();
    let mut changes = attributed(&["led_override"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    let subject = change_subject(&changes[0].change);
    let view = render_human_with(&report_of(changes), false);
    assert!(
        view.contains(&subject),
        "the subject a rule must match does not appear in the report:\n\
         subject = {subject}\n{view}"
    );
    // And it round-trips: the string lifted from the render mutes the change.
    let (rs2, dir) = ruleset_from(&format!("[[quiet]]\nmatch = \"{subject}\"\n"));
    let mut changes2 = attributed(&["led_override"]);
    let unmatched = apply_operator_rules(&mut changes2, &rs2, AUG_30);
    assert!(
        changes2[0].quiet,
        "a rule copied verbatim out of the report did not match"
    );
    assert!(unmatched.is_empty());
    fs::remove_dir_all(&dir).ok();
}

/// The arm that retires the silence. A rule that matches nothing is the failure
/// this feature actually produces — a typo, a missing `stat_device[*].` prefix,
/// or a mute gone stale after a rename — and in the `quiet = false` direction it
/// fails SILENTLY and makes the tool quieter than the operator wrote.
///
/// Needs no domain knowledge and no hand-maintained table, which is why it is
/// the honest replacement for the "you silenced something consequential"
/// warning that was correctly cut.
#[test]
fn rules_that_matched_nothing_are_reported() {
    let (rs, dir) = ruleset_from(
        r#"
[[quiet]]
match = "led_override*"

[[quiet]]
match = "stat_device [*].snmp_*"

[[quiet]]
match = "stat_device[*].name"
"#,
    );
    let mut changes = attributed(&["led_override", "name"]);
    let unmatched = apply_operator_rules(&mut changes, &rs, AUG_30);
    assert_eq!(
        unmatched,
        vec![
            "led_override*".to_string(),
            "stat_device [*].snmp_*".to_string()
        ],
        "the two mis-spelled rules must be named; the correct one must not be"
    );
    // Control: the rule that DID match actually muted something, so the report
    // above is not just "every rule is broken".
    assert!(changes.iter().any(|c| c.quiet));
    fs::remove_dir_all(&dir).ok();
}

/// The silent-quieter direction specifically: a `quiet = false` un-mute that
/// matches nothing leaves the change muted AND drops the exit code to 0. That
/// combination is the worst outcome available, so it must be reported.
#[test]
fn a_broken_unmute_is_reported_rather_than_silently_leaving_things_muted() {
    let (rs, dir) = ruleset_from(
        r#"
[[quiet]]
match = "stat_device[*].*"

[[quiet]]
match = "name"
quiet = false
"#,
    );
    let mut changes = attributed(&["name"]);
    let unmatched = apply_operator_rules(&mut changes, &rs, AUG_30);
    assert!(changes[0].quiet, "premise: the broad rule still mutes it");
    assert_eq!(
        unmatched,
        vec!["name".to_string()],
        "the un-mute did nothing and the tool must say so"
    );
    fs::remove_dir_all(&dir).ok();
}

/// Context keyed on a MAC must reach CHANGES, not just findings — and a MAC is
/// the identity worth keying on, because a name orphans the note exactly when
/// the device is renamed, which is the change most worth annotating. This
/// project's own acceptance capture is a rename.
#[test]
fn context_keyed_on_stable_identity_reaches_changes_and_survives_a_rename() {
    let (rs, dir) = ruleset_from(&format!(
        "[[context]]\nmatch = \"{MAC}\"\ntext = \"Office switch.\"\n"
    ));
    let mut renamed = change("name");
    renamed.entity = Some("Switch A m1".to_string()); // post-rename display name
    renamed.entity_key = Some(MAC.to_string());
    let mut changes = attribute(
        vec![renamed],
        &[],
        &EventEvidence {
            all_feed: vec![],
            admin_activity: vec![],
            device_alert: vec![],
            admin_activity_synced_at_ms: None,
            all_feed_synced_at_ms: None,
            all_feed_anomalies: 0,
            admin_activity_anomalies: 0,
        },
        Window {
            start_ms: AUG_30 - 60_000,
            end_ms: AUG_30 + 60_000,
        },
    );
    apply_operator_rules(&mut changes, &rs, AUG_30);
    assert_eq!(
        changes[0].context.as_deref(),
        Some("Office switch."),
        "a MAC-keyed note did not reach a change whose display name moved"
    );
    fs::remove_dir_all(&dir).ok();
}

/// The headline number must mean the same thing with and without `--all`.
/// The same report must not headline "1 config change(s)" and
/// "3 config change(s)" depending on the flag, and an all-muted report must
/// not headline "0 config change(s)" while a switch was renamed.
#[test]
fn the_headline_total_does_not_change_meaning_with_a_display_flag() {
    let (rs, dir) = ruleset_from("[[quiet]]\nmatch = \"stat_device[*].led_override*\"\n");
    let mut changes = attributed(&["led_override", "led_override_color", "name"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    let report = report_of(changes);
    for show_all in [false, true] {
        let view = render_human_with(&report, show_all);
        assert!(
            view.contains("3 config change(s)"),
            "headline must always be the TOTAL (show_all={show_all}):\n{view}"
        );
    }
    // A fully-muted report must not headline zero.
    let (rs2, dir2) = ruleset_from("[[quiet]]\nmatch = \"stat_device[*].*\"\n");
    let mut all_muted = attributed(&["name"]);
    apply_operator_rules(&mut all_muted, &rs2, AUG_30);
    let view = render_human_with(&report_of(all_muted), false);
    assert!(view.contains("1 config change(s)"), "{view}");
    assert!(!view.contains("0 config change(s)"), "{view}");
    fs::remove_dir_all(&dir).ok();
    fs::remove_dir_all(&dir2).ok();
}

/// Operator prose is echoed into reports, so a newline in it could forge a line
/// that looks like the tool's own finding. Rejected at load.
#[test]
fn operator_text_cannot_forge_tool_output() {
    let dir = scratch("forge");
    let path = dir.join("c.toml");
    fs::write(
        &path,
        "[[context]]\nmatch = \"Switch A\"\ntext = \"\"\"ok\n  ✓ ATTRIBUTED plan-0001  stat_device[X].channel\"\"\"\n",
    )
    .unwrap();
    let err = Ruleset::load(Some(&path)).unwrap_err().to_string();
    assert!(err.contains("newline"), "{err}");
    fs::remove_dir_all(&dir).ok();
}

/// At expiry the operator is being asked to decide again, so their own reason
/// must be in front of them, in the human output as well as in JSON.
#[test]
fn the_reason_is_shown_when_a_mute_expires() {
    let (rs, dir) = ruleset_from(
        "[[quiet]]\nmatch = \"stat_device[*].snmp_*\"\nwhy = \"cosmetic here\"\nexpires = \"2026-08-01\"\n",
    );
    let mut changes = attributed(&["snmp_contact"]);
    apply_operator_rules(&mut changes, &rs, AUG_30);
    let view = render_human_with(&report_of(changes), false);
    assert!(view.contains("expired 2026-08-01"), "{view}");
    assert!(
        view.contains("you had muted it because: cosmetic here"),
        "{view}"
    );
    fs::remove_dir_all(&dir).ok();
}

/// Two devices can share a display name (the corpus has two access points
/// with one name), which would render byte-identical headlines for changes on
/// DIFFERENT devices. The stable join key disambiguates, but only when the
/// display name is actually ambiguous within the report: appending a MAC to
/// every line would be noise.
#[test]
fn an_ambiguous_display_name_is_disambiguated_by_its_stable_key() {
    let rs = Ruleset::embedded().unwrap();
    let on = |key: &str, path: &str| ChangeEvent {
        surface: "stat_device".to_string(),
        entity: Some("AP IW".to_string()),
        entity_key: Some(key.to_string()),
        path: path.to_string(),
        from: Some(json!("Data")),
        to: Some(json!("PoE In + Data")),
    };
    let two_devices = attribute(
        vec![
            on("02:00:00:00:01:e8", "port_table[5].name"),
            on("02:00:00:00:02:e9", "port_table[5].name"),
        ],
        &[],
        &EventEvidence {
            all_feed: vec![],
            admin_activity: vec![],
            device_alert: vec![],
            admin_activity_synced_at_ms: None,
            all_feed_synced_at_ms: None,
            all_feed_anomalies: 0,
            admin_activity_anomalies: 0,
        },
        Window {
            start_ms: AUG_30 - 60_000,
            end_ms: AUG_30 + 60_000,
        },
    );
    let view = render_human_with(&report_of(two_devices), false);
    for key in ["02:00:00:00:01:e8", "02:00:00:00:02:e9"] {
        assert!(
            view.contains(key),
            "two devices share a display name and the report cannot tell them \
             apart:\n{view}"
        );
    }

    // ...and a report where the name IS unique must stay clean.
    let one = attribute(
        vec![on("02:00:00:00:01:e8", "port_table[5].name")],
        &[],
        &EventEvidence {
            all_feed: vec![],
            admin_activity: vec![],
            device_alert: vec![],
            admin_activity_synced_at_ms: None,
            all_feed_synced_at_ms: None,
            all_feed_anomalies: 0,
            admin_activity_anomalies: 0,
        },
        Window {
            start_ms: AUG_30 - 60_000,
            end_ms: AUG_30 + 60_000,
        },
    );
    let solo = render_human_with(&report_of(one), false);
    assert!(
        !solo.contains("02:00:00:00:01:e8"),
        "a unique display name should not be cluttered with its key:\n{solo}"
    );
    let _ = &rs;
}

/// `Subject::Site` findings must be annotatable, or the claim that an operator
/// can "annotate the deployment as a whole" is prose with nothing behind it.
/// This pins it: replacing the key list with `vec![]` must fail a test.
#[test]
fn a_site_scoped_finding_can_be_annotated_and_accepted() {
    let (rs, dir) = ruleset_from(
        "[[context]]\nmatch = \"radio_ai\"\ntext = \"Optimizer deliberately off.\"\naccepted = true\n",
    );
    // A snapshot carrying radio_ai but no devices: the optimizer rule speaks,
    // the radio rules refuse, which is exactly the shape we want to annotate.
    let mut responses = Map::new();
    responses.insert(
        "get_setting".to_string(),
        json!({"data": [{"key": "radio_ai", "enabled": true, "auto_enabled": true,
                         "cron_expr": "0 3 * * *", "optimize": ["channel"]}]}),
    );
    let mut report = uniscope::check::run_rules(&responses, &rs, Some(1_000 * 3_600_000));
    let warn_before = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warn)
        .count();
    assert!(
        warn_before > 0,
        "fixture must produce a warn-or-above finding or this proves nothing"
    );

    apply_context(&mut report, &rs);
    assert!(
        report.findings.iter().any(|f| f
            .context
            .as_deref()
            .is_some_and(|c| c.contains("deliberately off"))),
        "a site-scoped finding could not be annotated: {:#?}",
        report.findings
    );
    assert_eq!(
        actionable(&report),
        0,
        "accepted site-scoped finding still drove the exit code"
    );
    // Severity untouched, as everywhere else.
    assert_eq!(
        report
            .findings
            .iter()
            .filter(|f| f.severity >= Severity::Warn)
            .count(),
        warn_before
    );
    fs::remove_dir_all(&dir).ok();
}

/// Two devices can share a display name, so per-radio findings about
/// different devices would render byte-identical headers without
/// disambiguation.
#[test]
fn check_disambiguates_findings_that_share_a_display_name() {
    let rs = Ruleset::embedded().unwrap();
    let ap = |mac: &str, ch: u64| {
        // `port_table: []` as real APs report it: a row without one would be
        // named, with its MAC, as a device whose ports were not assessed.
        json!({"mac": mac, "name": "AP IW", "port_table": [],
               "radio_table": [{"name": "wifi1", "radio": "na", "channel": ch, "ht": 40}],
               "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36}]})
    };
    let mut responses = Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [ap("02:00:00:00:01:e8", 44), ap("02:00:00:00:02:e9", 157)]}),
    );
    let view = uniscope::check::render_human(&uniscope::check::run_rules(
        &responses,
        &rs,
        Some(1_000 * 3_600_000),
    ));
    for mac in ["02:00:00:00:01:e8", "02:00:00:00:02:e9"] {
        assert!(
            view.contains(mac),
            "two devices share a display name and the report cannot tell them apart:\n{view}"
        );
    }

    // ...and a unique name must NOT be cluttered with its MAC.
    let mut solo = Map::new();
    solo.insert(
        "stat_device".to_string(),
        json!({"data": [ap("02:00:00:00:01:e8", 44)]}),
    );
    let solo_view = uniscope::check::render_human(&uniscope::check::run_rules(
        &solo,
        &rs,
        Some(1_000 * 3_600_000),
    ));
    assert!(
        !solo_view.contains("02:00:00:00:01:e8"),
        "a unique display name should not carry its MAC:\n{solo_view}"
    );
}

/// A per-AP finding must NOT answer to the deployment-wide
/// `[[context]] match = "site"` idiom. Carried as
/// `Subject::Site { scope: "ap:<mac>" }`, three per-AP WARNings would be
/// accepted by a single site-wide annotation and the exit code would flip
/// 1 → 0.
///
/// It must also answer to the SAME spellings as every other finding about that
/// device — its MAC and its name — not a second `ap:<mac>` spelling.
#[test]
fn a_per_device_finding_does_not_answer_to_the_site_wide_annotation() {
    const MAC: &str = "02:00:00:00:00:aa";
    let hourly = || {
        let mut m = Map::new();
        let rows: Vec<Value> = (0..24)
            .map(|i| {
                json!({"ap": MAC, "time": 100 * 3_600_000u64 - (24 - i) * 3_600_000u64,
                       "wifi_tx_attempts": 1000.0, "tx_retries": 250.0})
            })
            .collect();
        m.insert("report_hourly_ap".to_string(), json!({"data": rows}));
        m.insert(
            "stat_device".to_string(),
            json!({"data": [{"mac": MAC, "name": "attic-ap"}]}),
        );
        m
    };
    let clock = Some(100 * 3_600_000u64);

    // Premise: it warns, and it drives the exit code.
    let (site_rs, dir) = ruleset_from(
        "[[context]]\nmatch = \"site\"\ntext = \"whole deployment is fine\"\naccepted = true\n",
    );
    let mut report = uniscope::check::run_rules(&hourly(), &site_rs, clock);
    assert!(
        actionable(&report) > 0,
        "fixture must warn or this proves nothing"
    );

    // A site-wide acceptance must NOT swallow it.
    apply_context(&mut report, &site_rs);
    assert!(
        actionable(&report) > 0,
        "a deployment-wide annotation accepted a per-device warning and flipped the exit code"
    );
    fs::remove_dir_all(&dir).ok();

    // ...while the device's own MAC does reach it, and so does its name — the
    // same two spellings a Radio-subject finding on that device answers to.
    for key in [MAC, "attic-ap"] {
        let (rs, d) = ruleset_from(&format!(
            "[[context]]\nmatch = \"{key}\"\ntext = \"known busy\"\naccepted = true\n"
        ));
        let mut r = uniscope::check::run_rules(&hourly(), &rs, clock);
        apply_context(&mut r, &rs);
        assert_eq!(
            actionable(&r),
            0,
            "match = {key:?} did not reach the device's own finding"
        );
        assert!(r.findings.iter().any(|f| f.context.is_some()));
        fs::remove_dir_all(&d).ok();
    }
}
