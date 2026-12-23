//! Contract tests for attribution: total (I20), corroboration orthogonal,
//! UnloggedChange only under the strict gap-free + covered precondition
//! (I19a). Event and ledger lines are SYNTHETIC (labeled) but shaped from
//! measured records: admin-activity entries (meta.actor literal API,
//! property_path radio_table[wifi0].channel, old/new values) and
//! AP_CHANGED_CHANNELS events (PREVIOUS_CHANNEL/CHANNEL parameters).

use serde_json::{Value, json};
use uniscope::attribute::{
    Attribution, Corroboration, Coverage, EventEvidence, Prediction, Window, attribute,
};
use uniscope::diff::ChangeEvent;
use uniscope::events::StreamLine;

mod common;

fn change(surface: &str, entity: &str, path: &str, from: Value, to: Value) -> ChangeEvent {
    ChangeEvent {
        surface: surface.to_string(),
        entity: Some(entity.to_string()),
        entity_key: None,
        path: path.to_string(),
        from: Some(from),
        to: Some(to),
    }
}

fn event(surface: &str, ts: u64, id: &str, record: Value) -> StreamLine {
    StreamLine::Event {
        surface: surface.to_string(),
        synced_at_ms: Some(ts),
        id: id.to_string(),
        ts_ms: ts,
        record,
    }
}

/// A healthy all feed straddling the window: events before start and after
/// end, no gaps, no admin-plane rows — silence that MEANS something.
fn covered_feed(window: Window) -> Vec<StreamLine> {
    vec![
        event(
            "all",
            window.start_ms - 10,
            "f1",
            json!({"id": "f1", "timestamp": window.start_ms - 10, "key": "CLIENT_ROAMED_2"}),
        ),
        event(
            "all",
            window.end_ms + 10,
            "f2",
            json!({"id": "f2", "timestamp": window.end_ms + 10, "key": "CLIENT_ROAMED_2"}),
        ),
    ]
}

const WINDOW: Window = Window {
    start_ms: 1_000_000,
    end_ms: 2_000_000,
};

/// A field-detail sidecar that demonstrably covers a window: one row whose ts
/// precedes the window's WIDENED start (the match search reads from
/// `start - tolerance`, so coverage must reach the same edge) and an ask
/// recorded past the widened end.
const SKEW: u64 = 5_000;

fn covering_sidecar(window: Window, asked_at: u64) -> (Vec<StreamLine>, Option<u64>) {
    (
        vec![StreamLine::Event {
            surface: "system_log_admin_activity".to_string(),
            synced_at_ms: Some(asked_at),
            id: "aa-floor".to_string(),
            ts_ms: window.start_ms - SKEW - 1,
            record: json!({"id": "aa-floor", "timestamp": window.start_ms - SKEW - 1,
                           "key": "MADE_CHANGES_ONE_SETTING",
                           "admin": {"name": "admin"},
                           "updates": [{"property_path": "something.else", "type": "UPDATE"}]}),
        }],
        Some(asked_at),
    )
}

fn no_events() -> EventEvidence {
    EventEvidence {
        all_feed: covered_feed(WINDOW),
        admin_activity: vec![],
        admin_activity_synced_at_ms: None,
        all_feed_synced_at_ms: None,
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
        device_alert: vec![],
    }
}

fn channel_change() -> ChangeEvent {
    change(
        "stat_device",
        "attic-ap",
        "radio_table[wifi0].channel",
        json!(11),
        json!(3),
    )
}

#[test]
fn ledger_prediction_attributes_and_admin_record_corroborates() {
    // The full happy path: pre-committed prediction + field-level admin
    // record → Attributed, EventFound with actor and exact timestamp.
    let prediction = Prediction {
        id: "note-1a7e".to_string(),
        claim_valid_ms: None,
        hypothesis: None,
        expects: None,
        control_of: None,
        recorded_at_ms: 900_000,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: None, // a channel plan is one experiment (I18)
        }],
    };
    let mut evidence = no_events();
    evidence.admin_activity = vec![event(
        "system_log_admin_activity",
        1_500_000,
        "aa1",
        json!({
            "id": "aa1", "timestamp": 1_500_000,
            "key": "MADE_CHANGES_ONE_SETTING_OBJECT",
            "meta": {"actor": "API"},
            "updates": [{"property_path": "radio_table[wifi0].channel",
                          "old_value": 11, "new_value": 3, "type": "UPDATE"}]
        }),
    )];

    let out = attribute(vec![channel_change()], &[prediction], &evidence, WINDOW);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].attribution,
        Attribution::Attributed {
            prediction_id: "note-1a7e".to_string()
        }
    );
    match &out[0].corroboration {
        Corroboration::EventFound {
            event_id,
            actor,
            occurred_at_ms,
        } => {
            assert_eq!(event_id, "aa1");
            assert_eq!(actor.as_deref(), Some("API"));
            assert_eq!(*occurred_at_ms, 1_500_000);
        }
        other => panic!("expected EventFound, got {other:?}"),
    }
    assert!(!out[0].unlogged);
}

#[test]
fn unlogged_fingerprint_requires_the_strict_precondition() {
    // Unattributed + gap-free covered feed + zero admin-plane rows in the
    // window = the WiFi Doctor fingerprint. This is the line the project
    // exists to print, so its precondition is tested from BOTH sides.
    let out = attribute(vec![channel_change()], &[], &no_events(), WINDOW);
    assert_eq!(out[0].attribution, Attribution::Unattributed);
    assert_eq!(out[0].corroboration, Corroboration::NoEventInWindow);
    assert!(out[0].unlogged, "the fingerprint must be asserted here");

    // Side 2a: a Gap overlapping the window forbids the accusation.
    let mut gapped = no_events();
    gapped.all_feed.push(StreamLine::Gap {
        surface: "all".to_string(),
        gap: uniscope::events::Gap {
            from_ms: 1_200_000,
            to_ms: Some(1_300_000),
            detected_at_ms: Some(1_400_000),
        },
    });
    let out = attribute(vec![channel_change()], &[], &gapped, WINDOW);
    assert!(matches!(
        out[0].corroboration,
        Corroboration::EventsUnavailable { .. }
    ));
    assert!(!out[0].unlogged, "a gap means we cannot accuse");

    // Side 2b: the feed not reaching the window start forbids it too.
    let young_feed = EventEvidence {
        all_feed: vec![event(
            "all",
            1_500_000,
            "f9",
            json!({"id": "f9", "timestamp": 1_500_000, "key": "CLIENT_ROAMED_2"}),
        )],
        admin_activity: vec![],
        admin_activity_synced_at_ms: None,
        all_feed_synced_at_ms: None,
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
        device_alert: vec![],
    };
    let out = attribute(vec![channel_change()], &[], &young_feed, WINDOW);
    match &out[0].corroboration {
        Corroboration::EventsUnavailable { reason } => {
            assert!(reason.contains("did not exist"), "{reason}")
        }
        other => panic!("expected EventsUnavailable, got {other:?}"),
    }
    assert!(!out[0].unlogged);
}

#[test]
fn admin_rows_without_field_detail_withhold_the_accusation() {
    // MADE_CHANGES rows in-window with no field-level match: the admin plane
    // was awake, so UNLOGGED is off the table. But WHY we cannot name the field
    // has two different answers with two different remedies, and this fixture
    // holds no field-detail sync at all — so the honest verdict is that OUR
    // coverage is the problem, stated actionably.
    let mut evidence = no_events();
    evidence.all_feed.push(event(
        "all",
        1_400_000,
        "mc1",
        json!({"id": "mc1", "timestamp": 1_400_000,
               "key": "MADE_CHANGES_MULTIPLE_SETTING_OBJECTS",
               "parameters": {"ADMIN": "admin", "ADMIN_ACTIVITY_ID": "aa-77"}}),
    ));
    let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
    assert_eq!(out[0].attribution, Attribution::Unattributed);
    match &out[0].corroboration {
        // No sync on record is NOT coverage (rule 3): absence propagates rather
        // than being read as "the vendor logged nothing".
        Corroboration::FieldCoverageStale {
            covered_through_ms,
            reason,
        } => {
            assert_eq!(*covered_through_ms, None);
            // The remedy must be the ACTIONABLE one for this arm.
            assert!(reason.contains("collect --events"), "{reason}")
        }
        other => panic!("expected FieldCoverageStale, got {other:?}"),
    }
    assert!(!out[0].unlogged);
}

/// The other half of the same fork, and the one that makes T4a measurable: when
/// our field-detail sidecar demonstrably covers the window and STILL names no
/// matching field, the vendor's own change log is provably partial.
///
/// This distinction is not academic. It cost a real finding: a
/// controller-initiated change to the optimizer's own enable switch
/// (`actor: MIGRATION`, 2026-08-30T10:58:32Z) rendered as an ambiguous hedge,
/// because the message read identically whether the gap was the vendor's or
/// ours.
#[test]
fn covered_field_detail_that_names_nothing_indicts_the_vendor_not_us() {
    let mut evidence = no_events();
    evidence.all_feed.push(event(
        "all",
        1_400_000,
        "mc1",
        json!({"id": "mc1", "timestamp": 1_400_000,
               "key": "MADE_CHANGES_MULTIPLE_SETTING_OBJECTS",
               "parameters": {"ADMIN": "admin", "ADMIN_ACTIVITY_ID": "aa-77"}}),
    ));
    let asked = WINDOW.end_ms + 60_000;
    let (rows, stamp) = covering_sidecar(WINDOW, asked);
    evidence.admin_activity = rows;
    evidence.admin_activity_synced_at_ms = stamp;

    let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
    match &out[0].corroboration {
        Corroboration::VendorSilentOnField {
            covered_through_ms,
            window_end_ms,
        } => {
            assert_eq!(*covered_through_ms, asked);
            assert_eq!(*window_end_ms, WINDOW.end_ms);
        }
        other => panic!("expected VendorSilentOnField, got {other:?}"),
    }
    // Still never UNLOGGED: the admin plane was awake, and that is what makes
    // the accusation false.
    assert!(!out[0].unlogged);
}

#[test]
fn withheld_updates_do_not_prove_vendor_silence() {
    let mut evidence = no_events();
    evidence.admin_activity.push(event(
        "system_log_admin_activity",
        1_400_000,
        "a1",
        json!({"uniscope_updates_withheld":true, "updates":[]}),
    ));
    let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
    assert!(matches!(
        out[0].corroboration,
        Corroboration::EventsUnavailable { .. }
    ));
    assert!(!out[0].unlogged);

    // Even a retained match may not be unique. Check both arrival orders.
    evidence.admin_activity.push(event("system_log_admin_activity", 1_500_000, "a2",
        json!({"updates":[{"property_path":"radio_table[wifi0].channel", "old_value":11,"new_value":3}]})));
    for _ in 0..2 {
        evidence.admin_activity.reverse();
        let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
        assert!(matches!(
            out[0].corroboration,
            Corroboration::EventsUnavailable { .. }
        ));
    }
}

/// Every way the accusation can be UNEARNED. Each is a way of telling the
/// operator the vendor omitted something we never actually looked for.
///
/// The test is written as a table because the arms share one bar: whatever the
/// reason, an unproven coverage claim must degrade to `FieldCoverageStale`, and
/// none of them may ever produce `UNLOGGED`.
#[test]
fn the_vendor_is_never_accused_over_a_window_we_did_not_read() {
    let admin_row = |ts: u64, id: &str| StreamLine::Event {
        surface: "system_log_admin_activity".to_string(),
        synced_at_ms: Some(WINDOW.end_ms + 60_000),
        id: id.to_string(),
        ts_ms: ts,
        record: json!({"id": id, "timestamp": ts, "key": "MADE_CHANGES_ONE_SETTING",
                       "admin": {"name": "admin"},
                       "updates": [{"property_path": "unrelated", "type": "UPDATE"}]}),
    };
    let cases: Vec<(&str, Vec<StreamLine>, Option<u64>)> = vec![
        // Never asked at all.
        (
            "no ask on record",
            vec![admin_row(WINDOW.start_ms - SKEW - 1, "a")],
            None,
        ),
        // Asked, but before the window closed.
        (
            "asked before the window closed",
            vec![admin_row(WINDOW.start_ms - SKEW - 1, "a")],
            Some(WINDOW.end_ms - 1),
        ),
        // Asked exactly at the window edge — but the MATCH SEARCH widens by the
        // skew tolerance, so coverage must reach the same widened edge or the
        // tool accuses the vendor over a tail it never read.
        (
            "asked exactly at the un-widened edge",
            vec![admin_row(WINDOW.start_ms - SKEW - 1, "a")],
            Some(WINDOW.end_ms),
        ),
        // Fresh ask, but the sidecar's oldest row POSTDATES the window: the
        // vendor's ~4-week retention pruned it before we ever looked.
        (
            "sidecar pruned past the window",
            vec![admin_row(WINDOW.end_ms + 10_000, "a")],
            Some(WINDOW.end_ms + 60_000),
        ),
        // A floor row inside the widened margin: the match search reads back to
        // `start - tolerance`, so a sidecar starting at `start_ms` leaves 5 s
        // the search reads and coverage never proved we hold.
        (
            "sidecar floor inside the skew margin",
            vec![admin_row(WINDOW.start_ms, "a")],
            Some(WINDOW.end_ms + 60_000),
        ),
        // Fresh ask, no rows at all: an empty sidecar cannot establish that it
        // reaches back before the window (rule 3a — empty is not clean).
        ("empty sidecar", vec![], Some(WINDOW.end_ms + 60_000)),
        // A recorded hole across the window. A gap is a record, not a silence
        // (I19a) — the same rule the all feed already obeys.
        (
            "recorded gap across the window",
            vec![
                admin_row(WINDOW.start_ms - SKEW - 1, "a"),
                StreamLine::Gap {
                    surface: "system_log_admin_activity".to_string(),
                    gap: uniscope::events::Gap {
                        from_ms: WINDOW.start_ms,
                        to_ms: Some(WINDOW.end_ms),
                        detected_at_ms: None,
                    },
                },
            ],
            Some(WINDOW.end_ms + 60_000),
        ),
    ];

    for (label, rows, stamp) in cases {
        let mut evidence = no_events();
        evidence.all_feed.push(event(
            "all",
            1_400_000,
            "mc1",
            json!({"id": "mc1", "timestamp": 1_400_000,
                   "key": "MADE_CHANGES_MULTIPLE_SETTING_OBJECTS",
                   "parameters": {"ADMIN": "admin", "ADMIN_ACTIVITY_ID": "aa-77"}}),
        ));
        evidence.admin_activity = rows;
        evidence.admin_activity_synced_at_ms = stamp;
        let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
        assert!(
            matches!(
                out[0].corroboration,
                Corroboration::FieldCoverageStale { .. }
            ),
            "[{label}] accused the vendor without coverage: {:?}",
            out[0].corroboration
        );
        assert!(!out[0].unlogged, "[{label}] manufactured an UNLOGGED claim");
        // The four arms do not mean the same thing to the operator: two are
        // fixed by re-syncing and two are not, and advising a command that
        // cannot help is the same defect as a stamp that never advances.
        if let Corroboration::FieldCoverageStale { reason, .. } = &out[0].corroboration {
            let fixable = matches!(
                label,
                "no ask on record"
                    | "asked before the window closed"
                    | "asked exactly at the un-widened edge"
            );
            assert_eq!(
                reason.contains("run `collect --events`") || reason.contains("run `collect"),
                fixable,
                "[{label}] gives {} advice: {reason}",
                if fixable {
                    "no actionable"
                } else {
                    "unworkable"
                }
            );
        }
    }

    // Sensitivity control (2a): the same harness MUST be able to reach the
    // accusation, or the loop above proves only that the branch is dead.
    let mut ok = no_events();
    ok.all_feed.push(event(
        "all",
        1_400_000,
        "mc1",
        json!({"id": "mc1", "timestamp": 1_400_000,
               "key": "MADE_CHANGES_MULTIPLE_SETTING_OBJECTS",
               "parameters": {"ADMIN": "admin", "ADMIN_ACTIVITY_ID": "aa-77"}}),
    ));
    let (rows, stamp) = covering_sidecar(WINDOW, WINDOW.end_ms + 60_000);
    ok.admin_activity = rows;
    ok.admin_activity_synced_at_ms = stamp;
    assert!(matches!(
        attribute(vec![channel_change()], &[], &ok, WINDOW)[0].corroboration,
        Corroboration::VendorSilentOnField { .. }
    ));
}

/// Coverage is when we ASKED, not what we RECEIVED — and the two genuinely
/// diverge, because a sync that finds nothing new appends no row and therefore
/// records no `synced_at_ms` anywhere.
///
/// A sidecar can hold exactly ONE `synced_at_ms` after five or more polls.
/// Reading rows as coverage would make `FieldCoverageStale` name a remedy
/// that cannot work — re-running `collect` changes no bytes, so the
/// message would never go away.
#[test]
fn coverage_comes_from_the_recorded_ask_not_from_the_rows() {
    let mut evidence = no_events();
    evidence.all_feed.push(event(
        "all",
        1_400_000,
        "mc1",
        json!({"id": "mc1", "timestamp": 1_400_000,
               "key": "MADE_CHANGES_MULTIPLE_SETTING_OBJECTS",
               "parameters": {"ADMIN": "admin", "ADMIN_ACTIVITY_ID": "aa-77"}}),
    ));
    // Rows whose own stamps are ANCIENT, but a recorded ask that is fresh: this
    // is the no-op-sync case, and it must count as covered.
    evidence.admin_activity = vec![StreamLine::Event {
        surface: "system_log_admin_activity".to_string(),
        synced_at_ms: Some(1), // stale row stamp, deliberately
        id: "old".to_string(),
        ts_ms: WINDOW.start_ms - SKEW - 1,
        record: json!({"id": "old", "timestamp": WINDOW.start_ms - SKEW - 1,
                       "key": "MADE_CHANGES_ONE_SETTING", "admin": {"name": "admin"},
                       "updates": [{"property_path": "unrelated", "type": "UPDATE"}]}),
    }];
    evidence.admin_activity_synced_at_ms = Some(WINDOW.end_ms + 60_000);
    assert!(
        matches!(
            attribute(vec![channel_change()], &[], &evidence, WINDOW)[0].corroboration,
            Corroboration::VendorSilentOnField { .. }
        ),
        "a fresh ask with stale rows must still count as coverage"
    );
}

#[test]
fn device_echoes_never_launder_channel_writes() {
    // AP_CHANGED_CHANNELS rows ECHO admin-plane channel writes (Measured).
    // A matching echo must therefore NEVER
    // attribute a config change to the device: doing so would relabel a
    // change made by a person or by the optimizer as a device event and
    // suppress the unattributed finding. The AttributedToDevice variant
    // stays in the model (I20) but nothing constructs it until a
    // device-plane CONFIG write is measured.
    let mut evidence = no_events();
    evidence.device_alert = vec![event(
        "system_log_device_alert",
        1_600_000,
        "da1",
        json!({"id": "da1", "timestamp": 1_600_000, "key": "AP_CHANGED_CHANNELS",
               "parameters": {"PREVIOUS_CHANNEL": "11", "CHANNEL": "3", "radio_band": "2.4"}}),
    )];
    let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
    assert_eq!(
        out[0].attribution,
        Attribution::Unattributed,
        "a device echo laundered a config write"
    );
    // The echo is device-plane, not admin-plane: it must not suppress the
    // UNLOGGED banner either (an optimizer that writes config silently while
    // its echo fires is exactly the fingerprint).
    assert_eq!(out[0].corroboration, Corroboration::NoEventInWindow);
    assert!(out[0].unlogged);
}

#[test]
fn a_prediction_recorded_after_the_window_cannot_attribute() {
    // F2 (T5's temporal half): a ledger line appended after the closing
    // snapshot — e.g. by the agent that just saw its own unattributed
    // change — is retroactive self-forgiveness and must not attribute.
    let late = Prediction {
        id: "note-late".to_string(),
        claim_valid_ms: None,
        hypothesis: None,
        expects: None,
        control_of: None,
        recorded_at_ms: WINDOW.end_ms + 1,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: None,
        }],
    };
    let out = attribute(vec![channel_change()], &[late], &no_events(), WINDOW);
    assert_eq!(out[0].attribution, Attribution::Unattributed);
}

#[test]
fn quiet_but_synced_feed_still_covers_the_window() {
    // coverage is proven by SYNC evidence, not ambient event luck. The
    // 03:00-optimizer scenario: nothing happened overnight EXCEPT the silent
    // change — old events only, but a sync ran after the window closed.
    let quiet = EventEvidence {
        all_feed: vec![StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(WINDOW.end_ms + 60_000), // sync ran after close
            id: "old1".to_string(),
            ts_ms: WINDOW.start_ms - 500_000, // the event itself is ancient
            record: json!({"id": "old1", "timestamp": WINDOW.start_ms - 500_000,
                            "key": "CLIENT_ROAMED_2"}),
        }],
        admin_activity: vec![],
        device_alert: vec![],
        admin_activity_synced_at_ms: None,
        all_feed_synced_at_ms: None,
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
    };
    let out = attribute(vec![channel_change()], &[], &quiet, WINDOW);
    assert_eq!(out[0].corroboration, Corroboration::NoEventInWindow);
    assert!(
        out[0].unlogged,
        "a quiet synced night must still support the fingerprint"
    );

    // And the converse: events exist but no sync ran past the window end —
    // silence is not yet meaningful.
    let lagging = EventEvidence {
        all_feed: vec![StreamLine::Event {
            surface: "all".to_string(),
            synced_at_ms: Some(WINDOW.start_ms), // sync predates window end
            id: "old2".to_string(),
            ts_ms: WINDOW.start_ms - 500_000,
            record: json!({"id": "old2", "timestamp": WINDOW.start_ms - 500_000,
                            "key": "CLIENT_ROAMED_2"}),
        }],
        admin_activity: vec![],
        device_alert: vec![],
        admin_activity_synced_at_ms: None,
        all_feed_synced_at_ms: None,
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
    };
    let out = attribute(vec![channel_change()], &[], &lagging, WINDOW);
    match &out[0].corroboration {
        Corroboration::EventsUnavailable { reason } => {
            assert!(reason.contains("no sync has run past"), "{reason}")
        }
        other => panic!("expected EventsUnavailable, got {other:?}"),
    }
    assert!(!out[0].unlogged);
}

#[test]
fn removed_entity_rows_withhold_the_accusation() {
    // REMOVED_ENTITY is an admin-plane CHANGE kind; a console deletion
    // in-window must land EventsUnavailable, never UNLOGGED.
    let mut evidence = no_events();
    evidence.all_feed.push(event(
        "all",
        1_400_000,
        "re1",
        json!({"id": "re1", "timestamp": 1_400_000, "key": "REMOVED_ENTITY"}),
    ));
    let out = attribute(
        vec![ChangeEvent {
            surface: "rest_wlanconf".to_string(),
            entity: Some("guest-net".to_string()),
            entity_key: None,
            path: "(object removed)".to_string(),
            from: Some(json!("guest-net")),
            to: None,
        }],
        &[],
        &evidence,
        WINDOW,
    );
    match &out[0].corroboration {
        Corroboration::FieldCoverageStale { .. } => {}
        other => panic!("expected FieldCoverageStale, got {other:?}"),
    }
    assert!(!out[0].unlogged);
}

#[test]
fn ambiguous_field_matches_withhold_exactness() {
    // two admin records both field-match (x_ values abstain) — no single
    // timestamp may be asserted.
    let mut evidence = no_events();
    let rec = |id: &str, ts: u64| {
        event(
            "system_log_admin_activity",
            ts,
            id,
            json!({"id": id, "timestamp": ts,
                   "updates": [{"property_path": "x_passphrase",
                                 "old_value": "a", "new_value": "b"}]}),
        )
    };
    evidence.admin_activity = vec![rec("aa1", 1_200_000), rec("aa2", 1_700_000)];
    let out = attribute(
        vec![ChangeEvent {
            surface: "rest_wlanconf".to_string(),
            entity: Some("ssid-1".to_string()),
            entity_key: None,
            path: "x_passphrase".to_string(),
            from: Some(json!("<redacted: x_* value changed>")),
            to: Some(json!("<redacted: x_* value changed>")),
        }],
        &[],
        &evidence,
        WINDOW,
    );
    match &out[0].corroboration {
        Corroboration::EventsUnavailable { reason } => {
            assert!(reason.contains("ambiguous"), "{reason}")
        }
        other => panic!("expected ambiguity withhold, got {other:?}"),
    }
}

#[test]
fn coverage_is_scoped_and_value_disagreement_is_not_corroboration() {
    // A prediction for a different path does not cover; an entity-scoped
    // prediction covers only its row.
    let wrong_path = Prediction {
        id: "note-a".to_string(),
        claim_valid_ms: None,
        hypothesis: None,
        expects: None,
        control_of: None,
        recorded_at_ms: 900_000,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].ht".to_string(),
            entity: None,
        }],
    };
    let scoped = Prediction {
        id: "note-b".to_string(),
        claim_valid_ms: None,
        hypothesis: None,
        expects: None,
        control_of: None,
        recorded_at_ms: 900_000,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: Some("other-ap".to_string()),
        }],
    };
    let out = attribute(
        vec![channel_change()],
        &[wrong_path, scoped],
        &no_events(),
        WINDOW,
    );
    assert_eq!(out[0].attribution, Attribution::Unattributed);

    // An admin record on the same path with DIFFERENT values is a different
    // change, not corroboration of this one.
    let mut evidence = no_events();
    evidence.admin_activity = vec![event(
        "system_log_admin_activity",
        1_500_000,
        "aa9",
        json!({"id": "aa9", "timestamp": 1_500_000,
               "updates": [{"property_path": "radio_table[wifi0].channel",
                             "old_value": 1, "new_value": 6}]}),
    )];
    let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
    assert!(
        !matches!(out[0].corroboration, Corroboration::EventFound { .. }),
        "value disagreement corroborated: {:?}",
        out[0].corroboration
    );
}

#[test]
fn out_of_window_records_neither_attribute_nor_corroborate() {
    let mut evidence = no_events();
    evidence.admin_activity = vec![event(
        "system_log_admin_activity",
        WINDOW.end_ms + 500_000, // after the window
        "aa-late",
        json!({"id": "aa-late", "timestamp": WINDOW.end_ms + 500_000,
               "updates": [{"property_path": "radio_table[wifi0].channel",
                             "old_value": 11, "new_value": 3}]}),
    )];
    let out = attribute(vec![channel_change()], &[], &evidence, WINDOW);
    assert!(!matches!(
        out[0].corroboration,
        Corroboration::EventFound { .. }
    ));
}

/// Coverage is a property of WHEN WE LOOKED, not of what came back.
///
/// A sync that finds nothing new appends nothing, so the rows cannot record the
/// ask. Reading the newest row's `synced_at_ms` would therefore freeze on a
/// quiet network while polls keep succeeding, and `diff` would report "no
/// sync has run past the window end" against a `cursor.json` that says
/// otherwise.
///
/// The DIRECTION of that error is what makes it serious. It under-claims: an
/// unproven feed blocks `UnloggedChange`, so it never accuses falsely — it
/// REFUSES falsely. And it refuses in proportion to how quiet the event plane
/// is, which disables the tripwire in exactly the scenario the tripwire exists
/// for: a controller rewriting configuration without logging it.
#[test]
fn feed_coverage_comes_from_the_cursor_not_the_rows() {
    // A feed whose only rows were synced BEFORE the window closed. The rows
    // alone cannot prove we ever looked afterwards.
    let stale_rows = || {
        vec![event(
            "all",
            WINDOW.start_ms - 10,
            "f1",
            json!({"id": "f1", "timestamp": WINDOW.start_ms - 10, "key": "CLIENT_ROAMED_2"}),
        )]
    };
    let attribute_with = |feed: Vec<StreamLine>, cursor: Option<u64>| {
        // StreamLine is not Clone; rebuild the stale feed per call instead.
        let evidence = EventEvidence {
            all_feed: feed,
            admin_activity: vec![],
            admin_activity_synced_at_ms: None,
            all_feed_synced_at_ms: cursor,
            all_feed_anomalies: 0,
            admin_activity_anomalies: 0,
            device_alert: vec![],
        };
        let out = uniscope::attribute::attribute(vec![channel_change()], &[], &evidence, WINDOW);
        format!("{:?}", out)
    };

    // CONTROL. Without this the assertion below proves nothing.
    assert!(
        attribute_with(stale_rows(), None).contains("no sync has run past"),
        "control failed: stale rows with no cursor must NOT prove coverage"
    );

    // The cursor records a completed poll after the window closed. Those polls
    // appended nothing precisely because nothing happened.
    assert!(
        !attribute_with(stale_rows(), Some(WINDOW.end_ms + 500_000))
            .contains("no sync has run past"),
        "a completed sync past the window end was invisible to attribution"
    );

    // MAX of the two, not the cursor alone. A crash between appending rows and
    // writing the cursor leaves the ROWS fresher, and events_sync.rs exists for
    // that window — taking the cursor alone would regress it.
    let fresh_rows = vec![
        event(
            "all",
            WINDOW.start_ms - 10,
            "f1",
            json!({"id": "f1", "timestamp": WINDOW.start_ms - 10, "key": "CLIENT_ROAMED_2"}),
        )
        .with_sync(WINDOW.end_ms + 500_000),
    ];
    assert!(
        !attribute_with(fresh_rows, Some(1_100_000)).contains("no sync has run past"),
        "rows fresher than the cursor were ignored — the post-crash window regressed"
    );

    // Absence propagates. No cursor and no row stamp is UNPROVABLE coverage,
    // never assumed-fresh.
    let unstamped = vec![StreamLine::Event {
        surface: "all".to_string(),
        synced_at_ms: None,
        id: "f1".to_string(),
        ts_ms: WINDOW.start_ms - 10,
        record: json!({"id": "f1", "timestamp": WINDOW.start_ms - 10, "key": "CLIENT_ROAMED_2"}),
    }];
    assert!(
        attribute_with(unstamped, None).contains("unprovable"),
        "a feed with no ask-time anywhere was treated as covered"
    );
}

/// Test-local: restamp a line's ask-time.
trait WithSync {
    fn with_sync(self, at: u64) -> Self;
}
impl WithSync for StreamLine {
    fn with_sync(self, at: u64) -> Self {
        match self {
            StreamLine::Event {
                surface,
                id,
                ts_ms,
                record,
                ..
            } => StreamLine::Event {
                surface,
                synced_at_ms: Some(at),
                id,
                ts_ms,
                record,
            },
            other => other,
        }
    }
}

/// The loud banner belongs to ONE case: nobody logged this, and we can prove we
/// were watching. Everything else that lacks a prediction gets a quiet label
/// naming what is actually known.
///
/// If the renderer printed `⚠ UNATTRIBUTED` on every change, including ones
/// whose very next line reads `corroborated by event … (actor: X)`, a reader
/// would treat a change a person made as one nobody made, which is the
/// highest-alarm class this tool has. Attribution and corroboration answer
/// different questions.
///
/// If the headline contradicts the line beneath it, the headline is wrong.
#[test]
fn the_alarm_banner_is_reserved_for_a_provably_unlogged_change() {
    let anchor = |stamp: &str| uniscope::diff::DiffAnchor {
        stamp: stamp.to_string(),
        integrity_hash: "deadbeef".to_string(),
        collected_at_ms: Some(WINDOW.end_ms),
    };
    let render = |evidence: &EventEvidence| {
        let changes = uniscope::attribute::attribute(vec![channel_change()], &[], evidence, WINDOW);
        let report = uniscope::attribute::AttributedDiffReport {
            schema: 1,
            baseline: anchor("base"),
            target: anchor("target"),
            changes,
            surface_notes: vec![],
        };
        uniscope::attribute::render_human_with(&report, true)
    };

    // A change with a co-occurring admin event must NOT scream. The actor still
    // appears on the detail line; the headline must not promote co-occurrence
    // to causation.
    let mut corroborated = no_events();
    corroborated.all_feed_synced_at_ms = Some(WINDOW.end_ms + 1);
    corroborated.admin_activity_synced_at_ms = Some(WINDOW.end_ms + SKEW + 1);
    // A field-level admin record that actually MATCHES the change. A
    // sidecar row that covered the window but named a different field would
    // correctly produce the alarm, and make this test pass for the wrong
    // reason.
    corroborated.admin_activity = vec![event(
        "system_log_admin_activity",
        1_500_000,
        "aa1",
        json!({
            "id": "aa1", "timestamp": 1_500_000,
            "key": "MADE_CHANGES_ONE_SETTING_OBJECT",
            "meta": {"actor": "API"},
            "admin": {"name": "someone"},
            "updates": [{"property_path": "radio_table[wifi0].channel",
                          "old_value": 11, "new_value": 3, "type": "UPDATE"}]
        }),
    )];
    let out = render(&corroborated);
    assert!(
        !out.contains("⚠ UNLOGGED"),
        "a corroborated change raised the unlogged alarm:\n{out}"
    );
    // Measured on controlled API and browser-console writes: both carry
    // meta.actor=API. It is not an origin discriminator, so the recorded admin
    // name wins when present; the meta literal remains the tested fallback in
    // ledger_prediction_attributes_and_admin_record_corroborates.
    assert!(out.contains("(actor: someone)"), "admin name lost:\n{out}");
    assert!(
        !out.contains("(actor: API)"),
        "non-discriminating meta.actor replaced the admin name:\n{out}"
    );

    // CONTROL, without which the above proves nothing: a demonstrably silent
    // admin plane over a gap-free window MUST still raise it.
    let silent = EventEvidence {
        all_feed: covered_feed(WINDOW),
        admin_activity: vec![],
        admin_activity_synced_at_ms: Some(WINDOW.end_ms + 1),
        all_feed_synced_at_ms: Some(WINDOW.end_ms + 1),
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
        device_alert: vec![],
    };
    let alarm = render(&silent);
    assert!(
        alarm.contains("⚠ UNLOGGED"),
        "the founding scenario stopped raising an alarm:\n{alarm}"
    );

    // And unprovable coverage is its own third state — neither alarm nor
    // reassurance. Absence propagates into the label.
    // A feed whose rows were synced BEFORE the window closed, and no cursor —
    // so neither source proves we looked afterwards. (`covered_feed` will not do
    // here: its rows carry stamps past the window end and therefore genuinely
    // DO prove coverage.)
    let unproven = EventEvidence {
        all_feed: vec![event(
            "all",
            WINDOW.start_ms - 10,
            "f1",
            json!({"id": "f1", "timestamp": WINDOW.start_ms - 10, "key": "CLIENT_ROAMED_2"}),
        )],
        admin_activity: vec![],
        admin_activity_synced_at_ms: None,
        all_feed_synced_at_ms: None,
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
        device_alert: vec![],
    };
    let u = render(&unproven);
    assert!(
        !u.contains("⚠ UNLOGGED") && u.contains("coverage unproven"),
        "unprovable coverage was rendered as one of the two certain states:\n{u}"
    );
}

// ---------------------------------------------------------------------------
// predict: reject a claim that cannot fail, then record one that can
// ---------------------------------------------------------------------------

/// THE CONTROL THAT STOPS THE TWO PATH SPELLINGS DRIFTING.
///
/// `covers()` is exact string equality, so `claimable_paths` must produce the
/// same strings `diff` emits — character for character. Two spellings of one
/// path is this project's most-repeated bug, so this runs a real diff over a
/// real pair and asserts every path it emits could have been claimed.
///
/// Without it, `predict` would refuse legitimate claims (or accept dead ones)
/// the moment either walk changed, and nothing would say so.
#[test]
fn claimable_paths_agree_with_the_paths_diff_emits() {
    let rs = uniscope::ruleset::Ruleset::embedded().unwrap();
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let raw: Value =
        serde_json::from_str(&std::fs::read_to_string(root.join("raw.json")).unwrap()).unwrap();
    let mut base = serde_json::Map::new();
    base.insert("stat_device".to_string(), raw.clone());

    // Perturb every scalar leaf so the diff is forced to emit a change for each
    // one. A diff with no changes would make this test vacuously pass.
    fn perturb(v: &mut Value) {
        match v {
            Value::Object(o) => o.values_mut().for_each(perturb),
            Value::Array(a) => a.iter_mut().for_each(perturb),
            Value::Number(n) => *v = Value::from(n.as_f64().unwrap_or(0.0) + 7.0),
            Value::Bool(b) => *v = Value::Bool(!*b),
            // Strings are LEFT ALONE on purpose. Rows are joined on a stable
            // identity derived from string fields, so perturbing them makes
            // every row read as removed-then-added and the diff emits object
            // markers instead of field paths.
            _ => {}
        }
    }
    let mut moved = raw.clone();
    perturb(&mut moved);
    let mut target = serde_json::Map::new();
    target.insert("stat_device".to_string(), moved);

    let snap = |r: serde_json::Map<String, Value>| uniscope::log::Snapshot {
        schema: uniscope::log::SCHEMA,
        collector: "test".to_string(),
        controller: uniscope::log::ControllerInfo {
            base_url: "https://192.0.2.1".to_string(),
            site_internal_name: "default".to_string(),
            version: None,
        },
        collected_at_ms: Some(1_000_000),
        duration_ms: 1,
        drift_hash: "0".to_string(),
        drift_basis: uniscope::log::drift_basis(&rs),
        fetches: vec![],
        responses: r,
    };
    let (changes, _) = uniscope::diff::diff_snapshots(&snap(base.clone()), &snap(target), &rs);
    let claimable = uniscope::diff::claimable_paths(&base, &rs);
    // Guard against a vacuous pass. The count is modest because the projection
    // holds only CONFIG — telemetry is excluded upstream — so perturbing every
    // scalar yields the config surface, not the whole payload.
    assert!(
        changes.len() >= 10 && claimable.len() > changes.len(),
        "vacuous: {} change(s) against {} claimable path(s)",
        changes.len(),
        claimable.len()
    );
    // Synthetic markers are not field paths and are not claimable by design.
    let missing: Vec<&str> = changes
        .iter()
        .map(|c| c.path.as_str())
        .filter(|p| !p.starts_with('(') && !p.ends_with(')'))
        .filter(|p| !claimable.contains(&("stat_device".to_string(), p.to_string())))
        .collect();
    assert!(
        missing.is_empty(),
        "{} path(s) diff emits could not be claimed — the two walks have diverged, so `predict` \
         would refuse legitimate claims: {:?}",
        missing.len(),
        &missing[..missing.len().min(5)]
    );
}

/// A claim must EXPIRE. Without an upper bound one record with `entity` omitted
/// silences that path's alarm forever, on every device — a permanent hole in
/// the tool's headline finding, opened by its own attribution mechanism.
#[test]
fn a_claim_stops_attributing_once_it_expires() {
    let live = Prediction {
        id: "pred-live".to_string(),
        recorded_at_ms: WINDOW.start_ms,
        claim_valid_ms: Some(WINDOW.end_ms - WINDOW.start_ms + 1),
        hypothesis: None,
        expects: None,
        control_of: None,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: None,
        }],
    };
    let mut expired = live.clone();
    expired.id = "pred-expired".to_string();
    // Expires one ms before the window closes.
    expired.claim_valid_ms = Some(WINDOW.end_ms - WINDOW.start_ms - 1);

    let attributed = |p: &Prediction| {
        matches!(
            uniscope::attribute::attribute(
                vec![channel_change()],
                std::slice::from_ref(p),
                &no_events(),
                WINDOW
            )[0]
            .attribution,
            Attribution::Attributed { .. }
        )
    };
    // CONTROL: a live claim MUST attribute, or the negative below is vacuous.
    assert!(attributed(&live), "a live claim failed to attribute");
    assert!(
        !attributed(&expired),
        "an expired claim still attributed — it would silence this alarm forever"
    );
}

/// A claim must predate the WINDOW it attributes into, not merely the moment
/// the window was observed.
///
/// Bounding on `window.end_ms` would let a claim recorded at 18:07 attribute a
/// change out of a `--since 24h` window that began the previous day — a claim
/// reaching backwards a full day. That is
/// post-hoc claiming, and "recorded before the outcome was known" is the only
/// property that makes the ledger worth keeping.
#[test]
fn a_claim_cannot_reach_backwards_into_a_window_that_predates_it() {
    let claim = |recorded_at_ms| Prediction {
        id: "pred-x".to_string(),
        recorded_at_ms,
        claim_valid_ms: Some(10_000_000),
        hypothesis: None,
        expects: None,
        control_of: None,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: None,
        }],
    };
    let attributed = |p: Prediction| {
        matches!(
            uniscope::attribute::attribute(vec![channel_change()], &[p], &no_events(), WINDOW)[0]
                .attribution,
            Attribution::Attributed { .. }
        )
    };
    // CONTROL: a claim recorded at or before the window's START attributes.
    // This is the intended flow — predict, change, collect, diff against the
    // previous snapshot — and without it the negative below proves nothing.
    assert!(
        attributed(claim(WINDOW.start_ms)),
        "the intended predict-then-change flow stopped attributing"
    );
    assert!(attributed(claim(WINDOW.start_ms - 1)));

    // Recorded INSIDE the window: the change may already have happened when the
    // claim was written, so it must not attribute.
    assert!(
        !attributed(claim(WINDOW.start_ms + 1)),
        "a claim recorded mid-window attributed a change that may predate it"
    );
    assert!(
        !attributed(claim(WINDOW.end_ms)),
        "a claim recorded at the window's end reached backwards across the whole window"
    );
}

#[test]
fn torn_ledger_tail_does_not_corrupt_next_prediction() {
    let dir = common::unique_scratch("torn-ledger");
    let ledger = dir.join("ledger.jsonl");
    std::fs::create_dir_all(&dir).unwrap();
    // Simulate a process dying mid-line without a trailing newline.
    std::fs::write(&ledger, "{\"kind\":\"prediction\",\"id\":\"torn").unwrap();

    let p = Prediction {
        id: "pred-survivor".to_string(),
        recorded_at_ms: 1_000,
        claim_valid_ms: Some(3_600_000),
        hypothesis: Some("after torn tail".to_string()),
        expects: None,
        control_of: None,
        covers: vec![],
    };
    uniscope::attribute::append_prediction(&ledger, &p).unwrap();

    let (preds, skipped) = uniscope::attribute::read_ledger(&ledger).unwrap();
    assert_eq!(
        skipped, 1,
        "torn fragment must stay visible as skipped evidence"
    );
    assert_eq!(preds.len(), 1, "appended prediction was glued to torn line");
    assert_eq!(preds[0].id, "pred-survivor");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn claim_scoped_by_entity_key_attributes_and_disambiguates_duplicate_names() {
    // Two distinct APs sharing one display name, as on the measured deployment. A prediction scoped by stable entity_key (MAC) must attribute ONLY
    // the matching device and leave its same-named sibling Unattributed.
    let mut c1 = change(
        "stat_device",
        "AP IW",
        "radio_table[wifi0].channel",
        json!(11),
        json!(6),
    );
    c1.entity_key = Some("02:00:00:00:01:e8".to_string());

    let mut c2 = change(
        "stat_device",
        "AP IW",
        "radio_table[wifi0].channel",
        json!(1),
        json!(6),
    );
    c2.entity_key = Some("02:00:00:00:02:e9".to_string());

    let pred = Prediction {
        id: "pred-mac-scoped".to_string(),
        recorded_at_ms: WINDOW.start_ms,
        claim_valid_ms: Some(10_000_000),
        hypothesis: Some("pin first AP IW only".to_string()),
        expects: None,
        control_of: None,
        covers: vec![Coverage {
            surface: "stat_device".to_string(),
            path: "radio_table[wifi0].channel".to_string(),
            entity: Some("02:00:00:00:01:e8".to_string()),
        }],
    };

    let out = attribute(vec![c1, c2], &[pred], &no_events(), WINDOW);
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0].attribution,
        Attribution::Attributed {
            prediction_id: "pred-mac-scoped".to_string()
        },
        "MAC-scoped claim failed to attribute matching entity_key"
    );
    assert_eq!(
        out[1].attribution,
        Attribution::Unattributed,
        "MAC-scoped claim leaked onto a different device sharing the display name"
    );
}

#[test]
fn admin_match_is_entity_scoped_when_record_carries_target_hints() {
    // Two devices both changing radio_table[wifi0].channel 11 -> 6 in the same
    // window with two target-tagged admin-activity records must corroborate
    // cleanly 1-to-1 (EventFound, NOT Ambiguous).
    let mut change_a = change(
        "stat_device",
        "ap-a",
        "radio_table[wifi0].channel",
        json!(11),
        json!(6),
    );
    change_a.entity_key = Some("aa:bb:cc:dd:ee:01".to_string());

    let mut change_b = change(
        "stat_device",
        "ap-b",
        "radio_table[wifi0].channel",
        json!(11),
        json!(6),
    );
    change_b.entity_key = Some("aa:bb:cc:dd:ee:02".to_string());

    let admin_a = event(
        "system_log_admin_activity",
        1_500_000,
        "aa-device-a",
        json!({
            "id": "aa-device-a",
            "timestamp": 1_500_000,
            "key": "MADE_CHANGES_ONE_SETTING",
            "admin": {"name": "alice"},
            "parameters": {"DEVICE": {"id": "AA-BB-CC-DD-EE-01"}},
            "updates": [{
                "property_path": "radio_table[wifi0].channel",
                "old_value": 11,
                "new_value": 6
            }]
        }),
    );
    let make_admin_b = || {
        event(
            "system_log_admin_activity",
            1_510_000,
            "aa-device-b",
            json!({
                "id": "aa-device-b",
                "timestamp": 1_510_000,
                "key": "MADE_CHANGES_ONE_SETTING",
                "admin": {"name": "bob"},
                "meta": {"display_property_value": "ap-b"},
                "updates": [{
                    "property_path": "radio_table[wifi0].channel",
                    "old_value": 11,
                    "new_value": 6
                }]
            }),
        )
    };

    let evidence = EventEvidence {
        all_feed: covered_feed(WINDOW),
        admin_activity: vec![admin_a, make_admin_b()],
        admin_activity_synced_at_ms: Some(WINDOW.end_ms + SKEW + 1),
        all_feed_synced_at_ms: Some(WINDOW.end_ms + 10),
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
        device_alert: vec![],
    };

    let out = attribute(vec![change_a.clone(), change_b], &[], &evidence, WINDOW);
    assert_eq!(out.len(), 2);
    assert_eq!(
        out[0].corroboration,
        Corroboration::EventFound {
            event_id: "aa-device-a".to_string(),
            actor: Some("alice".to_string()),
            occurred_at_ms: 1_500_000,
        },
        "ap-a should corroborate 1-to-1 via normalized MAC target hint"
    );
    assert_eq!(
        out[1].corroboration,
        Corroboration::EventFound {
            event_id: "aa-device-b".to_string(),
            actor: Some("bob".to_string()),
            occurred_at_ms: 1_510_000,
        },
        "ap-b should corroborate 1-to-1 via display_property_value target hint"
    );

    // A target-tagged admin record for ap-b must NEVER corroborate ap-a.
    let only_b = EventEvidence {
        all_feed: covered_feed(WINDOW),
        admin_activity: vec![make_admin_b()],
        admin_activity_synced_at_ms: Some(WINDOW.end_ms + SKEW + 1),
        all_feed_synced_at_ms: Some(WINDOW.end_ms + 10),
        all_feed_anomalies: 0,
        admin_activity_anomalies: 0,
        device_alert: vec![],
    };
    let out_a = attribute(vec![change_a], &[], &only_b, WINDOW);
    assert!(
        !matches!(out_a[0].corroboration, Corroboration::EventFound { .. }),
        "target-tagged record for ap-b must never corroborate ap-a: {:?}",
        out_a[0].corroboration
    );
}

#[test]
fn human_renderers_escape_terminal_control_and_bidi_chars_while_json_stays_raw() {
    let hostile = "\x1b[31mFAKE\n";
    let hostile_bidi = "safe\u{202e}evil";
    let mut c = change(
        "stat_device",
        hostile,
        "radio_table[wifi0].name",
        json!("before"),
        json!(hostile),
    );
    c.entity_key = Some("aa:bb:cc:dd:ee:01".to_string());

    let mut evidence = no_events();
    evidence.admin_activity = vec![event(
        "system_log_admin_activity",
        1_500_000,
        "aa-hostile",
        json!({
            "id": "aa-hostile",
            "timestamp": 1_500_000,
            "key": "MADE_CHANGES_ONE_SETTING",
            "admin": {"name": hostile_bidi},
            "updates": [{
                "property_path": "radio_table[wifi0].name",
                "old_value": "before",
                "new_value": hostile
            }]
        }),
    )];
    let changes = attribute(vec![c], &[], &evidence, WINDOW);
    let anchor = |stamp: &str| uniscope::diff::DiffAnchor {
        stamp: stamp.to_string(),
        integrity_hash: "deadbeef".to_string(),
        collected_at_ms: Some(WINDOW.end_ms),
    };
    let report = uniscope::attribute::AttributedDiffReport {
        schema: 1,
        baseline: anchor("base"),
        target: anchor("target"),
        changes,
        surface_notes: vec![],
    };

    let human = uniscope::attribute::render_human_with(&report, true);
    assert!(
        !human.contains('\x1b'),
        "raw ESC leaked into diff human output:\n{human:?}"
    );
    assert!(
        !human.contains('\u{202e}'),
        "raw bidi override leaked into diff human output:\n{human:?}"
    );
    assert!(
        human.contains("\\x1b[31mFAKE\\x0a"),
        "expected escaped \\x1b and \\x0a in diff human output:\n{human}"
    );
    assert!(
        human.contains("safe\\u{202e}evil"),
        "expected escaped bidi actor in diff human output:\n{human}"
    );
    // The headline containing the hostile entity must remain on ONE line (no
    // injected newline breaking out of the subject line).
    let headline = human
        .lines()
        .find(|line| line.contains("stat_device["))
        .expect("headline line present");
    assert!(
        headline.contains("stat_device[\\x1b[31mFAKE\\x0a].radio_table[wifi0].name"),
        "injected newline split the headline: {headline:?}"
    );

    // JSON output must remain untouched (exact raw values).
    let serialized: Value = serde_json::to_value(&report).unwrap();
    assert_eq!(serialized["changes"][0]["entity"], hostile);
    assert_eq!(serialized["changes"][0]["to"], hostile);
    assert_eq!(
        serialized["changes"][0]["corroboration"]["actor"],
        hostile_bidi
    );

    // Also verify check::render_human escapes hostile device names while keeping
    // the underlying CheckReport JSON raw.
    let mut responses = serde_json::Map::new();
    responses.insert(
        "stat_device".to_string(),
        json!({"data": [{
            "mac": "aa:bb:cc:dd:ee:01",
            "name": hostile,
            "radio_table": [{"name": "wifi1", "radio": "na", "channel": 44, "ht": 40}],
            "radio_table_stats": [{"name": "wifi1", "radio": "na", "channel": 36}]
        }]}),
    );
    let check_report = uniscope::check::run_rules(
        &responses,
        &uniscope::ruleset::Ruleset::embedded().unwrap(),
        Some(1_000 * 3_600_000),
    );
    let check_human = uniscope::check::render_human(&check_report);
    assert!(
        !check_human.contains('\x1b'),
        "raw ESC leaked into check human output:\n{check_human:?}"
    );
    assert!(
        check_human.contains("\\x1b[31mFAKE\\x0a"),
        "expected escaped device name in check human output:\n{check_human}"
    );
    let check_json: Value = serde_json::to_value(&check_report).unwrap();
    assert!(
        check_json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["subject"]["device_name"] == hostile),
        "check JSON must preserve raw device_name"
    );
}

#[test]
fn append_prediction_rejects_duplicate_prediction_id() {
    let dir = common::unique_scratch("dup-prediction");
    let ledger = dir.join("ledger.jsonl");
    std::fs::create_dir_all(&dir).unwrap();

    let p = Prediction {
        id: "pred-dup-123456".to_string(),
        recorded_at_ms: 1_000,
        claim_valid_ms: Some(3_600_000),
        hypothesis: Some("first write".to_string()),
        expects: None,
        control_of: None,
        covers: vec![],
    };

    uniscope::attribute::append_prediction(&ledger, &p).unwrap();

    let err = uniscope::attribute::append_prediction(&ledger, &p)
        .expect_err("second append with the same prediction id must fail");
    assert!(
        err.contains("pred-dup-123456") && err.contains("already exists"),
        "unexpected duplicate error: {err}"
    );

    let (preds, skipped) = uniscope::attribute::read_ledger(&ledger).unwrap();
    assert_eq!(skipped, 0);
    assert_eq!(
        preds.len(),
        1,
        "ledger must still contain exactly 1 record after rejected duplicate"
    );
    assert_eq!(preds[0].id, "pred-dup-123456");

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn malformed_event_lines_withhold_unlogged_and_vendor_silent_accusations() {
    // 1. Control: a clean, gap-free covered feed with no admin-plane rows
    //    asserts NoEventInWindow + unlogged.
    let clean = no_events();
    let control_unlogged = attribute(vec![channel_change()], &[], &clean, WINDOW);
    assert_eq!(
        control_unlogged[0].corroboration,
        Corroboration::NoEventInWindow
    );
    assert!(control_unlogged[0].unlogged);

    // With even 1 malformed line in all.jsonl, a damaged Gap or admin event
    // cannot be ruled out: withhold NoEventInWindow / UNLOGGED and report
    // EventsUnavailable citing all.jsonl.
    let mut damaged_all = no_events();
    damaged_all.all_feed_anomalies = 1;
    let out_all = attribute(vec![channel_change()], &[], &damaged_all, WINDOW);
    match &out_all[0].corroboration {
        Corroboration::EventsUnavailable { reason } => {
            assert!(
                reason.contains("all.jsonl") && reason.contains("malformed"),
                "expected malformed all.jsonl reason, got: {reason}"
            );
        }
        other => panic!("expected EventsUnavailable on all_feed_anomalies=1, got {other:?}"),
    }
    assert!(
        !out_all[0].unlogged,
        "malformed all.jsonl lines must withhold UNLOGGED"
    );

    // 2. Control: a clean covering sidecar with an admin-plane row in all.jsonl
    //    and no field match asserts VendorSilentOnField.
    let asked = WINDOW.end_ms + 60_000;
    let make_sidecar_evidence = |admin_anomalies: usize| {
        let mut ev = no_events();
        ev.all_feed.push(event(
            "all",
            1_400_000,
            "mc1",
            json!({
                "id": "mc1",
                "timestamp": 1_400_000,
                "key": "MADE_CHANGES_ONE_SETTING_OBJECT",
                "parameters": {"ADMIN": "admin"}
            }),
        ));
        let (rows, stamp) = covering_sidecar(WINDOW, asked);
        ev.admin_activity = rows;
        ev.admin_activity_synced_at_ms = stamp;
        ev.admin_activity_anomalies = admin_anomalies;
        ev
    };

    let control_vendor = attribute(
        vec![channel_change()],
        &[],
        &make_sidecar_evidence(0),
        WINDOW,
    );
    assert!(
        matches!(
            control_vendor[0].corroboration,
            Corroboration::VendorSilentOnField { .. }
        ),
        "control failed: clean covering sidecar must emit VendorSilentOnField, got {:?}",
        control_vendor[0].corroboration
    );

    // With 1 malformed line in admin-activity, withhold VendorSilentOnField
    // and return FieldCoverageStale citing the malformed admin-activity lines.
    let out_admin = attribute(
        vec![channel_change()],
        &[],
        &make_sidecar_evidence(1),
        WINDOW,
    );
    match &out_admin[0].corroboration {
        Corroboration::FieldCoverageStale {
            covered_through_ms,
            reason,
        } => {
            assert_eq!(*covered_through_ms, Some(asked));
            assert!(
                reason.contains("admin-activity") && reason.contains("malformed"),
                "expected malformed admin-activity reason, got: {reason}"
            );
            assert!(
                !reason.contains("run `collect"),
                "malformed append-only lines cannot be fixed by re-running collect: {reason}"
            );
        }
        other => {
            panic!("expected FieldCoverageStale on admin_activity_anomalies=1, got {other:?}")
        }
    }
    assert!(!out_admin[0].unlogged);
}
