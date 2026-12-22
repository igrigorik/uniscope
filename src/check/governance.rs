//! Governance and radio-configuration predicate rules.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::fields::{ChannelSetting, OptimizerPolicy, Radio};

use super::{
    CheckReport, Confidence, Evidence, Finding, Indeterminate, Severity, SleClass, Subject,
    indexed, radio_subject,
};

pub(super) const RULE_OPTIMIZER_STATE: &str = "governance.optimizer_state";

/// Report the optimizer's standing configuration, armed or not.
///
/// Reporting it when it is OFF is the point, not noise. A controller can
/// change this itself: `radio_ai.enabled` has been observed flipping from `true`
/// to `false` during a software migration, with no person involved
/// (Measured). The value is not something an operator can assume they still
/// know, and a standing statement of it is what makes the next flip legible.
///
/// NEITHER boolean is treated as the gate. The one observed combination is
/// `enabled: true` with `auto_enabled: false` and no channel movement
/// (Measured), which is *consistent with* `auto_enabled` gating execution
/// and does not isolate it — the other cells of that 2×2 have not been
/// observed. So this rule reports both and says the mechanism is
/// undetermined.
pub(super) fn rule_optimizer_state(policy: &OptimizerPolicy, report: &mut CheckReport) {
    let scope = || Subject::Site {
        scope: "radio_ai".to_string(),
    };
    let (enabled, auto) = (policy.enabled, policy.auto_enabled);
    if enabled.is_none() && auto.is_none() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_OPTIMIZER_STATE,
            subject: Some(scope()),
            reason: "radio_ai carries neither `enabled` nor `auto_enabled` — armed-ness unknowable"
                .to_string(),
        });
        return;
    }
    report.rules_evaluated.insert(RULE_OPTIMIZER_STATE);
    // "Armed" is NOT a claim about what will happen. It is shorthand for "at
    // least one gate reads true", and the summary says so, because the repo's
    // only measurement of this 2x2 is `enabled: true` + `auto_enabled: false`
    // with NO channel movement over six days. A finding asserting risk on
    // that cell would be refuted by the one observation we have.
    let a_gate_is_true = enabled == Some(true) || auto == Some(true);
    let schedule = policy
        .cron_expr
        .clone()
        .unwrap_or_else(|| "(no cron_expr)".to_string());

    let first = Evidence::at("radio_ai.enabled", fmt_bool(enabled), "get_setting");
    let mut rest = vec![
        Evidence::at("radio_ai.auto_enabled", fmt_bool(auto), "get_setting"),
        Evidence::at("radio_ai.cron_expr", schedule.clone(), "get_setting"),
    ];
    // Absent lists print as "unset", never as `[]`. An empty list is a
    // measured fact ("it optimizes nothing"); an absent one is not, and
    // rendering them alike is the same error `fmt_bool` exists to prevent
    // (rule 3).
    let fmt_list = |v: &Option<Vec<String>>| match v {
        Some(items) => format!("{items:?}"),
        None => "unset".to_string(),
    };
    rest.push(Evidence::at(
        "radio_ai.optimize",
        fmt_list(&policy.optimize),
        "get_setting",
    ));
    rest.push(Evidence::at(
        "radio_ai.radios",
        fmt_list(&policy.radios),
        "get_setting",
    ));

    // ONE summary shape for every cell of the 2x2, because the rule knows the
    // same amount in all four: the field values, the schedule, and that the
    // gating mechanism is undetermined. Saying "not armed" when both read
    // false would adjudicate a cell nobody has observed, and saying "at risk
    // on the next tick" when either reads true is refuted by the one
    // measurement there is.
    let summary = format!(
        "a scheduled channel optimizer is configured on cron {schedule} with enabled={}, \
         auto_enabled={}. Which of the two booleans gates execution is UNDETERMINED: the only \
         observation on record is enabled=true with auto_enabled=false and no channel movement \
         over six days, which fits several mechanisms and isolates none. Reported in every state \
         because this is an undocumented settings object that has been observed changing with no \
         human actor",
        fmt_bool(enabled),
        fmt_bool(auto)
    );

    report.findings.push(Finding::new(
        RULE_OPTIMIZER_STATE,
        SleClass::Governance,
        // Warn when a gate reads true: not a prediction, a request for attention
        // on a setting whose effect is undetermined and whose blast radius is
        // every pinned channel in its band list.
        if a_gate_is_true {
            Severity::Warn
        } else {
            Severity::Info
        },
        // MEDIUM, not High. The field values are read directly; what they MEAN
        // is inferred, and confidence is about the finding, not the parse.
        Confidence::Medium,
        scope(),
        summary,
        first,
        rest,
        "set exactly one of the two booleans true, let the cron fire, and record whether any \
         channel in the band list moves — one such observation per cell isolates the gate and \
         retires the UNDETERMINED in this finding"
            .to_string(),
    ));
}

pub(super) const RULE_CLASSIFICATION_COVERAGE: &str = "coverage.classification";

/// How much of the device object this tool actually has an opinion about.
///
/// I25: L2 decides deterministically and conservatively — an unlisted field is
/// configuration, so ignorance costs noise and never silence — but *whether* an
/// unknown field is really a setting is L3 judgment. This rule turns the size of
/// that gap from an assumption buried in TOML into a number the operator sees,
/// the same instinct as the reachability matrix: completeness is data.
///
/// SCOPE, stated because it is narrower than it looks: `check` is pure over ONE
/// snapshot, so it can report the classified/unclassified split and nothing
/// about qualification. Whether a given classification is *supported* needs the
/// event log and a second snapshot, which is `diff`'s domain — and `diff`
/// already emits it: a change reported `VendorSilentOnField` is precisely a
/// field the vendor's own log covers and declines to name, i.e. an unqualified
/// classification. The triage queue was already in the output; this rule states
/// the standing total that queue is drawn from.
pub(super) fn rule_classification_coverage(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    report: &mut CheckReport,
) {
    let subject = || Subject::Site {
        scope: "classification".to_string(),
    };
    let Some(rule) = ruleset.surface("stat_device") else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLASSIFICATION_COVERAGE,
            subject: Some(subject()),
            reason: "the ruleset does not classify stat_device — coverage unknowable".to_string(),
        });
        return;
    };
    let Some(rows) = responses
        .get("stat_device")
        .and_then(|b| b.get("data"))
        .and_then(Value::as_array)
    else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLASSIFICATION_COVERAGE,
            subject: Some(subject()),
            reason: "stat_device absent from this snapshot — see its reachability matrix"
                .to_string(),
        });
        return;
    };

    let mut observed: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for row in rows {
        if let Some(obj) = row.as_object() {
            observed.extend(obj.keys().cloned());
        }
    }
    if observed.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLASSIFICATION_COVERAGE,
            subject: Some(subject()),
            // Empty is not clean (rule 3a): zero rows is a different fact from
            // a device with no fields, and neither supports a coverage claim.
            reason: "stat_device returned no field-bearing rows — coverage unknowable".to_string(),
        });
        return;
    }
    report.rules_evaluated.insert(RULE_CLASSIFICATION_COVERAGE);

    let telemetry = observed
        .iter()
        .filter(|f| !ruleset.is_config_path("stat_device", f))
        .count();
    let unclassified = observed.len() - telemetry;

    report.findings.push(Finding::new(
        RULE_CLASSIFICATION_COVERAGE,
        SleClass::Meta,
        // INFO, deliberately. This is the tool describing its own epistemic
        // state, not a fault in the network, and it must never drive an exit
        // code — an operator paged nightly because a vendor object is large
        // would learn to ignore the number that matters.
        Severity::Info,
        Confidence::High,
        subject(),
        format!(
            "{} of {} observed top-level stat_device fields are unclassified and treated as \
             configuration; {} are listed as telemetry. Two limits on that count, both real: it \
             is TOP-LEVEL only, so a field counted here may still have reading leaves excluded \
             inside it (I22a — `port_table` is exactly that), and a `[[quiet]]` rule can suppress \
             any of them from a report while leaving them in the log. Whether an unclassified \
             field is really a setting is a judgment, not a fact this tool holds — `diff` names \
             the ones that have actually moved without the vendor's log confirming them, and \
             those are the ones worth qualifying",
            unclassified,
            observed.len(),
            telemetry
        ),
        Evidence::at(
            "stat_device top-level fields observed",
            format!("{}", observed.len()),
            "stat_device",
        ),
        vec![
            Evidence::at("classified telemetry", format!("{telemetry}"), "ruleset"),
            Evidence::at(
                "unclassified (treated as config)",
                format!("{unclassified}"),
                "ruleset",
            ),
            Evidence::at("ruleset", ruleset.fingerprint().to_string(), "ruleset"),
            Evidence::at("classification mode", format!("{:?}", rule.mode), "ruleset"),
        ],
        "a field in the unclassified set that moves while the vendor's admin log names it — the \
         vendor has just qualified it as configuration, and it leaves this set without anyone \
         judging anything"
            .to_string(),
    ));
}

fn fmt_bool(b: Option<bool>) -> String {
    // Absence is a third value and prints as one (rule 3): "unset" is not
    // "false", and for a gate on a channel optimizer that difference matters.
    match b {
        Some(true) => "true".to_string(),
        Some(false) => "false".to_string(),
        None => "unset".to_string(),
    }
}

pub(super) const RULE_CHANNEL_AUTO: &str = "governance.channel_auto";

/// `radio_table[].channel` is a NUMBER when pinned and the STRING `"auto"`
/// when never pinned — the single highest-signal config fact in the API,
/// with no console-UI equivalent. This rule reports
/// never-pinned radios as INFO: whoever steers such a radio — the
/// controller's optimizer, or a mesh parent via wireless uplink — it is not
/// the operator's pin, and on a deliberately-tuned deployment that is worth
/// knowing. It is a fact about who holds the pen, not a fault.
pub(super) fn rule_channel_auto(radios: &[Radio], report: &mut CheckReport) {
    for radio in radios {
        let subject = radio_subject(radio);
        let Some(config) = &radio.config else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_CHANNEL_AUTO,
                subject: Some(subject),
                reason: "radio has telemetry but no radio_table config entry".to_string(),
            });
            continue;
        };
        let radio_name = config.name.as_deref();
        match &config.channel {
            Some(ChannelSetting::Auto) => {
                report.rules_evaluated.insert(RULE_CHANNEL_AUTO);
                // Operating channel rides along as evidence only when the
                // vendor reported one; an absent field is not spelled
                // "unknown" (rule 3 — the vendor spelled nothing).
                let operating = radio.stats.as_ref().and_then(|s| s.channel);

                // A wireless-uplink mesh child's
                // backhaul radio FOLLOWS its parent's channel by necessity —
                // "auto" is the only correct setting there, and advising a
                // pin would break the backhaul or force a re-parent. The
                // discriminator is channel equality with uplink.channel
                // (Measured on the corpus mesh child: both 44) — no band
                // table. Without the equality, expectedness is not claimed.
                let expected_mesh_follow = radio.device.uplink_type.as_deref() == Some("wireless")
                    && operating.is_some()
                    && operating == radio.device.uplink_channel;

                let summary = match (operating, expected_mesh_follow) {
                    (Some(ch), true) => format!(
                        "channel is never-pinned (\"auto\") — expected: the wireless mesh uplink \
                         follows its parent's channel ({ch}); pinning this radio would break or \
                         re-parent the backhaul"
                    ),
                    (Some(ch), false) => format!(
                        "channel is never-pinned (\"auto\"); operating on {ch} at snapshot time"
                    ),
                    (None, _) => {
                        "channel is never-pinned (\"auto\"); operating channel not reported"
                            .to_string()
                    }
                };
                let mut rest = Vec::new();
                if let Some(ch) = operating {
                    rest.push(Evidence {
                        name: indexed("radio_table_stats", radio_name, "channel"),
                        value: ch.to_string(),
                        source: "stat_device".to_string(),
                    });
                }
                if expected_mesh_follow {
                    rest.push(Evidence {
                        name: "uplink.type".to_string(),
                        value: "wireless".to_string(),
                        source: "stat_device".to_string(),
                    });
                    if let Some(up) = radio.device.uplink_channel {
                        rest.push(Evidence {
                            name: "uplink.channel".to_string(),
                            value: up.to_string(),
                            source: "stat_device".to_string(),
                        });
                    }
                }
                let falsifier = if expected_mesh_follow {
                    // NOT "pin it": that advice degrades a mesh child.
                    "the uplink becomes wired (uplink.type != wireless), after which auto is an \
                     operator choice again; or the operating channel diverges from uplink.channel, \
                     breaking the expected-follow explanation"
                        .to_string()
                } else {
                    "radio_table[].channel becomes a number after the operator pins it".to_string()
                };
                report.findings.push(Finding::new(
                    RULE_CHANNEL_AUTO,
                    SleClass::Governance,
                    Severity::Info,
                    Confidence::High,
                    subject,
                    summary,
                    Evidence {
                        name: indexed("radio_table", radio_name, "channel"),
                        value: "\"auto\"".to_string(),
                        source: "stat_device".to_string(),
                    },
                    rest,
                    falsifier,
                ));
            }
            Some(ChannelSetting::Pinned(_)) => {
                // pinned is the quiet case
                report.rules_evaluated.insert(RULE_CHANNEL_AUTO);
            }
            Some(ChannelSetting::Unrecognized(raw)) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CHANNEL_AUTO,
                    subject: Some(subject),
                    reason: format!(
                        "channel setting {raw:?} is neither a number nor \"auto\" — refusing to classify"
                    ),
                });
            }
            None => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CHANNEL_AUTO,
                    subject: Some(subject),
                    reason: "radio_table entry carries no channel field".to_string(),
                });
            }
        }
    }
}

pub const RULE_CHANNEL_NOT_IN_EFFECT: &str = "governance.channel_not_in_effect";

/// Configured channel ≠ operating channel (I20 corollary: one comparison,
/// high signal). Three explanations, not distinguished here — the event
/// log may corroborate one; this rule only SEES:
///
/// - **DFS displacement**: radar → vacate via CSA, ≥30-minute non-occupancy,
///   and no prompt return (current firmware attempts a nightly reset toward
///   the configured channel — Sourced, community/firmware crontab — so the
///   displaced state persists hours-to-a-day, ample for snapshot cadence).
/// - **Mesh-follow**: a wirelessly-meshed child's backhaul radio operates on
///   its uplink parent's channel regardless of its own pin — persistent and
///   structural, not an event. The disambiguating field (`uplink.type`)
///   rides along as evidence, and confidence drops to Medium because the
///   benign explanation is live.
/// - **Something that does not log itself** — the case this project exists
///   for; only the diff/event join can say.
///
/// A displacement on a non-DFS channel has a SMALLER explanation space
/// (radar cannot evict from non-DFS spectrum) — noted for the L3 reader, not
/// encoded: per-channel regulatory tables are jurisdiction-dependent and the
/// vendor exposes only radio-level DFS capability (the hand-maintained-table
/// smell, refused).
///
/// Known limit, stated: `radio_table_stats.state` is decoded but not
/// consulted — the corpus exhibits only `RUN` (8/8), no source documents
/// non-RUN channel semantics, and a guard for a state nobody has observed
/// would be speculation. A transient stale reading heals via falsifier
/// leg 1 on the next snapshot; the vendor's `last_channel` field exists if a
/// staleness argument ever needs testing.
pub(super) fn rule_channel_not_in_effect(radios: &[Radio], report: &mut CheckReport) {
    for radio in radios {
        let subject = radio_subject(radio);
        let Some(config) = &radio.config else {
            // Pinned-ness is unknowable without the config side: this rule
            // declares itself per-rule rather than delegating its silence to
            // the auto rule's report (a consumer filtering by rule id must
            // see the refusal).
            report.indeterminate.push(Indeterminate {
                rule: RULE_CHANNEL_NOT_IN_EFFECT,
                subject: Some(subject),
                reason:
                    "radio has telemetry but no radio_table config entry — pinned-ness unknowable"
                        .to_string(),
            });
            continue;
        };
        let radio_name = config.name.as_deref();
        let configured = match &config.channel {
            Some(ChannelSetting::Pinned(c)) => *c,
            // Measured not-pinned: nothing to be out of effect. Quiet is
            // correct here — the auto rule carries this radio's finding.
            Some(ChannelSetting::Auto) => {
                report.rules_evaluated.insert(RULE_CHANNEL_NOT_IN_EFFECT);
                continue;
            }
            // UNKNOWN pinned-ness is the same epistemic state as a missing
            // config side: per-rule refusal, never delegation silence — a
            // consumer filtering by this rule id must see it.
            Some(ChannelSetting::Unrecognized(raw)) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CHANNEL_NOT_IN_EFFECT,
                    subject: Some(subject),
                    reason: format!(
                        "channel setting {raw:?} is neither a number nor \"auto\" — pinned-ness unknowable"
                    ),
                });
                continue;
            }
            None => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CHANNEL_NOT_IN_EFFECT,
                    subject: Some(subject),
                    reason: "radio_table entry carries no channel field — pinned-ness unknowable"
                        .to_string(),
                });
                continue;
            }
        };
        let Some(stats) = &radio.stats else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_CHANNEL_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: "pinned radio has no radio_table_stats telemetry to compare".to_string(),
            });
            continue;
        };
        let Some(operating) = stats.channel else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_CHANNEL_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: "radio_table_stats entry carries no channel field".to_string(),
            });
            continue;
        };
        report.rules_evaluated.insert(RULE_CHANNEL_NOT_IN_EFFECT);
        if operating != configured {
            let wireless_uplink = radio.device.uplink_type.as_deref() == Some("wireless");
            let mut rest = vec![Evidence {
                name: indexed("radio_table_stats", radio_name, "channel"),
                value: operating.to_string(),
                source: "stat_device".to_string(),
            }];
            if let Some(uplink) = &radio.device.uplink_type {
                rest.push(Evidence {
                    name: "uplink.type".to_string(),
                    value: uplink.clone(),
                    source: "stat_device".to_string(),
                });
            }
            report.findings.push(Finding::new(
                RULE_CHANNEL_NOT_IN_EFFECT,
                SleClass::Governance,
                Severity::Warn,
                // A live benign explanation (mesh-follow) caps confidence.
                if wireless_uplink {
                    Confidence::Medium
                } else {
                    Confidence::High
                },
                subject,
                format!(
                    "configured channel {configured} is not in effect; operating on {operating} at snapshot time{}",
                    if wireless_uplink {
                        " (device has a wireless mesh uplink — the backhaul follows its parent's channel)"
                    } else {
                        ""
                    }
                ),
                Evidence {
                    name: indexed("radio_table", radio_name, "channel"),
                    value: configured.to_string(),
                    source: "stat_device".to_string(),
                },
                rest,
                "the next snapshot shows operating == configured (DFS displacement self-heals on \
                 firmware's nightly reset; transients heal sooner); or an AP_CHANGED_CHANNELS/radar \
                 event explains the move; or the device's wireless mesh uplink \
                 explains it structurally — re-check after wiring or re-parenting the mesh child"
                    .to_string(),
            ));
        }
    }
}

pub(super) const RULE_WIDTH_NOT_IN_EFFECT: &str = "governance.width_not_in_effect";

/// Configured channel width (`radio_table[].ht`) != operating channel width
/// (`radio_table_stats[].bw`). Direct twin of `governance.channel_not_in_effect`.
pub(super) fn rule_width_not_in_effect(radios: &[Radio], report: &mut CheckReport) {
    let mut evaluated_any = false;
    for radio in radios {
        let subject = radio_subject(radio);
        let Some(config) = &radio.config else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WIDTH_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: "radio has telemetry but no radio_table config entry — configured channel \
                         width unknowable"
                    .to_string(),
            });
            continue;
        };
        let radio_name = config.name.as_deref();
        let Some(configured) = config.width_mhz else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WIDTH_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: "radio_table entry carries no ht (configured width) field".to_string(),
            });
            continue;
        };
        let Some(stats) = &radio.stats else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WIDTH_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: "radio has no radio_table_stats telemetry to compare channel width"
                    .to_string(),
            });
            continue;
        };
        let Some(operating) = stats.width_mhz else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WIDTH_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: "radio_table_stats entry carries no bw (operating width) field".to_string(),
            });
            continue;
        };
        if configured == 0 || operating == 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WIDTH_NOT_IN_EFFECT,
                subject: Some(subject),
                reason: format!(
                    "zero channel width reported (ht={configured} MHz, bw={operating} MHz) — \
                     inactive/disabled radio or DFS CAC sentinel, not a valid operating width"
                ),
            });
            continue;
        }
        evaluated_any = true;
        if operating != configured {
            let wireless_uplink = radio.device.uplink_type.as_deref() == Some("wireless");
            let mut rest = vec![Evidence::at(
                indexed("radio_table_stats", radio_name, "bw"),
                format!("{operating} MHz"),
                "stat_device",
            )];
            if let Some(uplink) = &radio.device.uplink_type {
                rest.push(Evidence::at("uplink.type", uplink.clone(), "stat_device"));
            }
            if let Some(band) = config.band.as_deref().or(stats.band.as_deref()) {
                rest.push(Evidence::at("radio band", band, "stat_device"));
            }
            let mesh_clause = if wireless_uplink {
                " (device has a wireless mesh uplink — the backhaul may follow its parent's \
                 channel width)"
            } else {
                ""
            };
            let (explanations, falsifier) = if operating < configured {
                (
                    "This is consistent with 2.4 GHz 802.11n OBSS 20/40 coexistence fallback \
                     when neighboring BSSs are heard, 5 GHz DFS/regulatory or edge-channel width \
                     fallback, 6 GHz AFC/LPI width fallback, wireless mesh parent width follow \
                     when `uplink.type == \"wireless\"`, or a controller/provisioning mismatch — \
                     and THIS MEASUREMENT CANNOT TELL THEM APART",
                    "check `radio_table_stats[].bw` in a subsequent snapshot after confirming \
                     regulatory/DFS/AFC constraints, 2.4 GHz OBSS 20/40 coexistence conditions, \
                     or wireless mesh parent width, or after re-provisioning the AP; if operating \
                     `bw` matches configured `ht`, the mismatch was transient or resolved",
                )
            } else {
                (
                    "This is consistent with wireless mesh parent width follow when \
                     `uplink.type == \"wireless\"`, or a controller/provisioning/optimizer \
                     mismatch — and THIS MEASUREMENT CANNOT TELL THEM APART",
                    "check `radio_table_stats[].bw` in a subsequent snapshot after confirming \
                     wireless mesh parent width, controller/optimizer settings, or \
                     re-provisioning the AP; if operating `bw` matches configured `ht`, the \
                     mismatch was transient or resolved",
                )
            };
            report.findings.push(Finding::new(
                RULE_WIDTH_NOT_IN_EFFECT,
                SleClass::Governance,
                Severity::Warn,
                if wireless_uplink {
                    Confidence::Medium
                } else {
                    Confidence::High
                },
                subject,
                format!(
                    "configured channel width {configured} MHz is not in effect; operating at \
                     {operating} MHz at snapshot time{mesh_clause}. {explanations}"
                ),
                Evidence::at(
                    indexed("radio_table", radio_name, "ht"),
                    format!("{configured} MHz"),
                    "stat_device",
                ),
                rest,
                falsifier.to_string(),
            ));
        }
    }
    if evaluated_any {
        report.rules_evaluated.insert(RULE_WIDTH_NOT_IN_EFFECT);
    }
}

pub(super) const RULE_MIN_RSSI_ACTIVE: &str = "governance.min_rssi_active";

/// Standing configuration fact: minimum RSSI enforcement is active on a radio
/// (`min_rssi_enabled == Some(true)`). Reads BOTH `min_rssi_enabled` and
/// `min_rssi` so dead `min_rssi` residue when `min_rssi_enabled == false`
/// never triggers a false finding.
pub(super) fn rule_min_rssi_active(radios: &[Radio], report: &mut CheckReport) {
    let mut evaluated_any = false;
    for radio in radios {
        let subject = radio_subject(radio);
        let Some(config) = &radio.config else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_MIN_RSSI_ACTIVE,
                subject: Some(subject),
                reason: "radio has telemetry but no radio_table config entry — min_rssi_enabled \
                         unknowable"
                    .to_string(),
            });
            continue;
        };
        let radio_name = config.name.as_deref();
        match config.min_rssi_enabled {
            None => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_MIN_RSSI_ACTIVE,
                    subject: Some(subject),
                    reason: "radio_table entry carries no min_rssi_enabled field — minimum RSSI \
                             enforcement unknowable"
                        .to_string(),
                });
            }
            Some(false) => {
                // Disabled: quiet even if `min_rssi` retains dead config residue.
                evaluated_any = true;
            }
            Some(true) => {
                let Some(dbm) = config.min_rssi else {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_MIN_RSSI_ACTIVE,
                        subject: Some(subject),
                        reason: "radio_table entry has min_rssi_enabled == true but carries no \
                                 min_rssi threshold — active kick threshold unknowable"
                            .to_string(),
                    });
                    continue;
                };
                if !dbm.value().is_finite() || dbm.value() >= 0.0 {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_MIN_RSSI_ACTIVE,
                        subject: Some(subject),
                        reason: format!(
                            "radio_table entry has min_rssi_enabled == true with non-negative or \
                             non-finite min_rssi ({}) — receive RSSI thresholds in dBm are \
                             negative and a non-negative value may be legacy UniFi positive \
                             SNR-dB encoding; refusing to mislabel units",
                            dbm.value()
                        ),
                    });
                    continue;
                }
                evaluated_any = true;
                report.findings.push(Finding::new(
                    RULE_MIN_RSSI_ACTIVE,
                    SleClass::Governance,
                    Severity::Info,
                    Confidence::High,
                    subject,
                    format!(
                        "minimum RSSI enforcement is active at {:.0} dBm \
                         (`min_rssi_enabled = true`). Minimum RSSI causes the AP to \
                         deauthenticate clients based on AP-side uplink signal, which differs \
                         from the client's downlink view and can trigger disconnect/re-association \
                         kick-loops when no better AP is available. Standing configuration fact — \
                         intentional on high-density overlapping cells, disruptive where coverage \
                         does not overlap",
                        dbm.value()
                    ),
                    Evidence::at(
                        indexed("radio_table", radio_name, "min_rssi_enabled"),
                        "true",
                        "stat_device",
                    ),
                    vec![
                        Evidence::at(
                            indexed("radio_table", radio_name, "min_rssi"),
                            format!("{:.0} dBm", dbm.value()),
                            "stat_device",
                        ),
                        Evidence::at(
                            "uplink/downlink asymmetry",
                            "min_rssi is enforced on AP-side receive (uplink) signal, whereas \
                             roaming decisions are made by the client on downlink signal"
                                .to_string(),
                            "reasoned",
                        ),
                    ],
                    "disable `min_rssi_enabled` (confirm `radio_table[].min_rssi_enabled == false`) \
                     or inspect `events/all.jsonl` for repeated deauthentication/re-association \
                     kicks of the same client MAC on this AP; if no clients are cycling in \
                     kick-loops and neighboring AP coverage overlaps cleanly, this setting is not \
                     causing disruption"
                        .to_string(),
                ));
            }
        }
    }
    if evaluated_any {
        report.rules_evaluated.insert(RULE_MIN_RSSI_ACTIVE);
    }
}

pub(super) const RULE_BAND_2G_OVERLAP_RISK: &str = "governance.band_2g_overlap_risk";

/// 2.4 GHz (`band == "ng"`) operating channel/width overlap risk: fires when a
/// 2.4 GHz radio operates wider than 20 MHz (e.g. 40 MHz) or on an
/// adjacent-overlapping channel outside `{1, 6, 11}`. Evaluates operating
/// `radio_table_stats` only — never conflates config intent with operating
/// state. Does NOT flag two APs sharing channel 11 at 20 MHz (pigeonhole
/// principle on 4+ AP sites).
pub(super) fn rule_band_2g_overlap_risk(radios: &[Radio], report: &mut CheckReport) {
    let mut evaluated_any = false;
    for radio in radios {
        let band = radio
            .stats
            .as_ref()
            .and_then(|s| s.band.as_deref())
            .or_else(|| radio.config.as_ref().and_then(|c| c.band.as_deref()));
        if band != Some("ng") {
            continue;
        }
        let subject = radio_subject(radio);
        let Some(stats) = &radio.stats else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_BAND_2G_OVERLAP_RISK,
                subject: Some(subject),
                reason: "2.4 GHz (ng) radio has no radio_table_stats telemetry — operating \
                         channel and width unknowable"
                    .to_string(),
            });
            continue;
        };
        let (Some(channel), Some(width_mhz)) = (stats.channel, stats.width_mhz) else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_BAND_2G_OVERLAP_RISK,
                subject: Some(subject),
                reason: format!(
                    "2.4 GHz (ng) radio lacks operating channel or width in radio_table_stats \
                     (channel={:?}, bw={:?}) — refusing to conflate config intent with operating \
                     state",
                    stats.channel, stats.width_mhz
                ),
            });
            continue;
        };
        if channel == 0 || width_mhz == 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_BAND_2G_OVERLAP_RISK,
                subject: Some(subject),
                reason: format!(
                    "2.4 GHz (ng) radio reports zero channel or width in radio_table_stats \
                     (channel={channel}, bw={width_mhz} MHz) — inactive/disabled radio or CAC \
                     sentinel, not a valid operating channel/width"
                ),
            });
            continue;
        }
        evaluated_any = true;
        let wide = width_mhz > 20;
        let non_1_6_11 = !matches!(channel, 1 | 6 | 11);
        if !wide && !non_1_6_11 {
            continue;
        }
        let radio_name = stats
            .name
            .as_deref()
            .or_else(|| radio.config.as_ref().and_then(|c| c.name.as_deref()));
        let trigger_desc = match (wide, non_1_6_11) {
            (true, true) => format!(
                "operating on 2.4 GHz channel {channel} at {width_mhz} MHz — both wider than 20 \
                 MHz (consuming two of the three non-overlapping 20 MHz channels ({{1, 6, 11}})) \
                 and outside the standard 20 MHz non-overlapping {{1, 6, 11}} plan"
            ),
            (true, false) => format!(
                "operating at {width_mhz} MHz on 2.4 GHz channel {channel} — wider than 20 MHz \
                 consumes two of the three non-overlapping 20 MHz channels ({{1, 6, 11}}) and \
                 creates adjacent-channel overlap risk"
            ),
            (false, true) => format!(
                "operating on 2.4 GHz channel {channel} at {width_mhz} MHz — outside the standard \
                 20 MHz non-overlapping {{1, 6, 11}} plan (note: channel 14 is JP-only 802.11b), \
                 creating adjacent-channel overlap risk"
            ),
            (false, false) => unreachable!(),
        };
        report.findings.push(Finding::new(
            RULE_BAND_2G_OVERLAP_RISK,
            SleClass::Governance,
            Severity::Info,
            Confidence::High,
            subject,
            format!(
                "{trigger_desc}. This assumes a 20 MHz {{1, 6, 11}} non-overlapping plan. \
                 Competing explanations: a deliberate regional 4-channel 1/5/9/13 plan \
                 (EU/ETSI), a legacy single-AP or isolated rural deployment with no 2.4 GHz \
                 neighbors where 40 MHz is intentional, or controller auto-channel selection — \
                 and THIS MEASUREMENT CANNOT TELL THEM APART"
            ),
            Evidence::at(
                indexed("radio_table_stats", radio_name, "channel"),
                channel.to_string(),
                "stat_device",
            ),
            vec![
                Evidence::at(
                    indexed("radio_table_stats", radio_name, "bw"),
                    format!("{width_mhz} MHz"),
                    "stat_device",
                ),
                Evidence::at(
                    indexed("radio_table_stats", radio_name, "radio"),
                    "ng (2.4 GHz)",
                    "stat_device",
                ),
                Evidence::at(
                    "plan assumption",
                    "20 MHz non-overlapping {1, 6, 11} plan; EU/ETSI 1/5/9/13 is a valid regional \
                     alternative"
                        .to_string(),
                    "reasoned",
                ),
            ],
            "verify via own-site 2.4 GHz sibling APs in `stat/device` and neighboring BSSs in \
             `stat/rogueap` whether other 2.4 GHz BSSs occupy overlapping channels, or confirm \
             whether this site intentionally runs a regional 1/5/9/13 (EU/ETSI) plan or an \
             isolated single-AP 40 MHz deployment"
                .to_string(),
        ));
    }
    if evaluated_any {
        report.rules_evaluated.insert(RULE_BAND_2G_OVERLAP_RISK);
    }
}

pub(super) const RULE_TX_POWER_AUTO_OR_MAX: &str = "governance.tx_power_auto_or_max";

/// Multi-AP transmit power governance: flags radios configured with
/// `tx_power_mode == "auto"` or operating at/above `max_txpower` on multi-AP
/// sites (`>= 2` APs with radios).
///
/// UniFi's `"auto"` TX power mode defaults to maximum hardware/regulatory
/// power rather than dynamically balancing cells, creating AP/client
/// link-budget asymmetry (APs shout farther than mobile clients can transmit
/// back) and unnecessary cell overlap on multi-AP sites. Single-AP sites stay
/// quiet because maximum power on a solo AP is often deliberate.
pub(super) fn rule_tx_power_auto_or_max(radios: &[Radio], report: &mut CheckReport) {
    let ap_macs: BTreeSet<&str> = radios.iter().map(|r| r.device.mac.as_str()).collect();
    if ap_macs.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_TX_POWER_AUTO_OR_MAX,
            subject: None,
            reason: "stat/device carries no AP radios in this snapshot — TX power mode is \
                     unobserved, not clean"
                .to_string(),
        });
        return;
    }
    if ap_macs.len() < 2 {
        // Single-AP site: mark evaluated and stay silent (no false alarm for solo APs).
        report.rules_evaluated.insert(RULE_TX_POWER_AUTO_OR_MAX);
        return;
    }

    let mut evaluated_any = false;
    for radio in radios {
        let subject = radio_subject(radio);
        let tx_power_mode = radio
            .config
            .as_ref()
            .and_then(|c| c.tx_power_mode.as_deref());
        let tx_power_dbm = radio
            .stats
            .as_ref()
            .and_then(|s| s.tx_power.map(|d| d.value()));
        let max_txpower_dbm = radio
            .config
            .as_ref()
            .and_then(|c| c.max_txpower.map(|d| d.value()));
        let has_power_pair = tx_power_dbm.is_some() && max_txpower_dbm.is_some();

        if tx_power_mode.is_none() && !has_power_pair {
            report.indeterminate.push(Indeterminate {
                rule: RULE_TX_POWER_AUTO_OR_MAX,
                subject: Some(subject),
                reason: "radio carries neither radio_table[].tx_power_mode nor both \
                         radio_table_stats[].tx_power and radio_table[].max_txpower — TX power \
                         headroom unknowable"
                    .to_string(),
            });
            continue;
        }
        evaluated_any = true;

        let is_auto = tx_power_mode == Some("auto");
        let at_max = tx_power_dbm
            .zip(max_txpower_dbm)
            .filter(|(tx, max)| tx >= max);
        if !is_auto && at_max.is_none() {
            continue;
        }

        let radio_name = radio
            .config
            .as_ref()
            .and_then(|c| c.name.as_deref())
            .or_else(|| radio.stats.as_ref().and_then(|s| s.name.as_deref()));

        let mut ev = Vec::new();
        if let Some(mode) = tx_power_mode {
            ev.push(Evidence::at(
                indexed("radio_table", radio_name, "tx_power_mode"),
                mode,
                "stat_device",
            ));
        }
        if let Some(tx) = tx_power_dbm {
            ev.push(Evidence::at(
                indexed("radio_table_stats", radio_name, "tx_power"),
                format!("{tx:.1} dBm"),
                "stat_device",
            ));
        }
        if let Some(max) = max_txpower_dbm {
            ev.push(Evidence::at(
                indexed("radio_table", radio_name, "max_txpower"),
                format!("{max:.1} dBm"),
                "stat_device",
            ));
        }
        ev.push(Evidence::at(
            "site AP count",
            format!("{} APs with radios (multi-AP site)", ap_macs.len()),
            "stat_device",
        ));

        let trigger = match (is_auto, at_max) {
            (true, Some((tx, max))) => format!(
                "TX power is set to \"auto\" and operating at {tx:.1} dBm (at/above \
                 max_txpower {max:.1} dBm)"
            ),
            (true, None) => "TX power mode is set to \"auto\"".to_string(),
            (false, Some((tx, max))) => format!(
                "operating TX power {tx:.1} dBm is at or above hardware/regulatory \
                 max_txpower {max:.1} dBm"
            ),
            (false, None) => continue,
        };

        let first = ev.remove(0);
        report.findings.push(Finding::new(
            RULE_TX_POWER_AUTO_OR_MAX,
            SleClass::Governance,
            Severity::Info,
            Confidence::High,
            subject,
            format!(
                "{trigger} on a {}-AP site. UniFi's \"auto\" TX power mode defaults to maximum \
                 hardware power rather than balancing cells, which creates AP/client link-budget \
                 asymmetry (the AP broadcasts farther than mobile clients can transmit back), \
                 widens co-channel overlap, and encourages sticky clients. Standing configuration \
                 fact — may be intentional on widely spaced outdoor or low-density APs",
                ap_macs.len()
            ),
            first,
            ev,
            "set an explicit manual TX power below max_txpower (`tx_power_mode != \"auto\"` and \
             `tx_power < max_txpower`), or verify via walk-test and `stat/sta` client signal \
             distribution that wide AP spacing makes full TX power necessary without causing \
             sticky clients or co-channel contention"
                .to_string(),
        ));
    }

    if evaluated_any {
        report.rules_evaluated.insert(RULE_TX_POWER_AUTO_OR_MAX);
    }
}

pub(super) const RULE_TX_POWER_BAND_IMBALANCE: &str = "governance.tx_power_band_imbalance";

/// Per-AP 5 GHz vs 2.4 GHz transmit power balance. Free-space path loss at
/// 2.4 GHz is about 6.5 to 7.7 dB lower than at 5 GHz (Reasoned: Friis,
/// 20·log10 of the frequency ratio, 2412–2462 MHz against 5180–5825 MHz), so
/// equal or close EIRP can make 2.4 GHz appear stronger at a dual-band client
/// and bias it onto 2.4 GHz.
///
/// Uses EIRP (`tx_power + antenna_gain`) when BOTH bands report antenna gain,
/// else conducted `tx_power` (explicitly labeled in evidence). Severity is
/// `Warn` on multi-AP sites (`>= 2` APs) and `Info` on single-AP sites.
pub(super) fn rule_tx_power_band_imbalance(
    radios: &[Radio],
    ruleset: &crate::ruleset::Ruleset,
    report: &mut CheckReport,
) {
    let threshold = ruleset.thresholds.band_power_delta_db();
    let mut by_device: BTreeMap<&str, Vec<&Radio>> = BTreeMap::new();
    for radio in radios {
        by_device
            .entry(radio.device.mac.as_str())
            .or_default()
            .push(radio);
    }

    let ap_count = by_device.len();
    let severity = if ap_count >= 2 {
        Severity::Warn
    } else {
        Severity::Info
    };

    let mut evaluated_any = false;
    for (mac, dev_radios) in &by_device {
        let find_band = |target: &str| -> Option<(&Radio, f64)> {
            dev_radios.iter().copied().find_map(|r| {
                let band = r
                    .stats
                    .as_ref()
                    .and_then(|s| s.band.as_deref())
                    .or_else(|| r.config.as_ref().and_then(|c| c.band.as_deref()));
                if band != Some(target) {
                    return None;
                }
                let tx = r.stats.as_ref()?.tx_power?.value();
                Some((r, tx))
            })
        };
        let (Some((r_ng, tx_2g)), Some((r_na, tx_5g))) = (find_band("ng"), find_band("na")) else {
            continue;
        };
        evaluated_any = true;
        let gain_2g = r_ng
            .stats
            .as_ref()
            .and_then(|s| s.gain.map(|g| g.value()))
            .or_else(|| {
                r_ng.config
                    .as_ref()
                    .and_then(|c| c.antenna_gain.map(|g| g.value()))
            });
        let gain_5g = r_na
            .stats
            .as_ref()
            .and_then(|s| s.gain.map(|g| g.value()))
            .or_else(|| {
                r_na.config
                    .as_ref()
                    .and_then(|c| c.antenna_gain.map(|g| g.value()))
            });

        let (power_2g, power_5g, basis_label, detail_2g, detail_5g) = match (gain_2g, gain_5g) {
            (Some(g2), Some(g5)) => (
                tx_2g + g2,
                tx_5g + g5,
                "EIRP (tx_power + antenna_gain)",
                format!("{:.1} dBm EIRP ({tx_2g:.1} dBm + {g2:.1} dBi)", tx_2g + g2),
                format!("{:.1} dBm EIRP ({tx_5g:.1} dBm + {g5:.1} dBi)", tx_5g + g5),
            ),
            _ => (
                tx_2g,
                tx_5g,
                "conducted tx_power (antenna_gain absent on at least one band)",
                format!("{tx_2g:.1} dBm conducted"),
                format!("{tx_5g:.1} dBm conducted"),
            ),
        };

        let delta = power_5g - power_2g;
        if delta >= threshold {
            continue;
        }

        let subject = Subject::Device {
            mac: (*mac).to_string(),
            name: r_na
                .device
                .name
                .clone()
                .or_else(|| r_ng.device.name.clone()),
        };

        report.findings.push(Finding::new(
            RULE_TX_POWER_BAND_IMBALANCE,
            SleClass::Governance,
            severity,
            Confidence::Medium,
            subject,
            format!(
                "5 GHz minus 2.4 GHz TX power delta is {delta:.1} dB ({detail_5g} vs \
                 {detail_2g}), below the {threshold:.1} dB threshold in force ({basis_label}). \
                 Free-space path loss at 2.4 GHz is about 6.5 to 7.7 dB lower than at 5 GHz, so \
                 equal or close EIRP can make 2.4 GHz appear stronger at the client and bias \
                 dual-band clients onto 2.4 GHz. Competing explanations: deliberate 2.4 GHz range extension for \
                 distant IoT clients, a single-band coverage gap, or regulatory 5 GHz EIRP caps \
                 — and THIS MEASUREMENT CANNOT TELL THEM APART"
            ),
            Evidence::at(
                "power delta (5 GHz - 2.4 GHz)",
                format!("{delta:.1} dB"),
                "stat_device",
            ),
            vec![
                Evidence::at("power basis", basis_label, "stat_device"),
                Evidence::at("5 GHz (na) power", detail_5g, "stat_device"),
                Evidence::at("2.4 GHz (ng) power", detail_2g, "stat_device"),
                Evidence::at(
                    "threshold in force (thresholds.band_power_delta_db)",
                    format!("{threshold:.1} dB"),
                    "config",
                ),
                Evidence::at(
                    "site topology",
                    format!(
                        "{ap_count} AP(s) with radios ({})",
                        if ap_count >= 2 {
                            "multi-AP -> Warn"
                        } else {
                            "single-AP -> Info"
                        }
                    ),
                    "stat_device",
                ),
            ],
            format!(
                "lower 2.4 GHz TX power (or raise 5 GHz TX power within regulatory limits) so \
                 (5 GHz - 2.4 GHz) >= {threshold:.1} dB and confirm in `stat/device`; or inspect \
                 `stat/sta` band distribution to verify whether dual-band clients are actually \
                 selecting 2.4 GHz over 5 GHz on this AP"
            ),
        ));
    }

    if evaluated_any {
        report.rules_evaluated.insert(RULE_TX_POWER_BAND_IMBALANCE);
    } else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_TX_POWER_BAND_IMBALANCE,
            subject: None,
            reason: "no AP in stat/device carries comparable 2.4 GHz (ng) and 5 GHz (na) \
                     radio_table_stats[].tx_power readings — band power balance unknowable"
                .to_string(),
        });
    }
}

pub const RULE_DFS_RADAR_RECURRING: &str = "governance.dfs_radar_recurring";

fn extract_event_device_mac(record: &Value) -> String {
    let params = record.get("parameters");
    let raw = params
        .and_then(|p| p.get("DEVICE"))
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str)
        .or_else(|| {
            params
                .and_then(|p| p.get("AP"))
                .and_then(|a| a.get("id"))
                .and_then(Value::as_str)
        })
        .or_else(|| record.get("ap").and_then(Value::as_str))
        .unwrap_or("unknown")
        .trim();
    crate::types::Mac::parse(raw)
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|_| {
            if raw.is_empty() {
                "unknown".to_string()
            } else {
                raw.to_string()
            }
        })
}

fn extract_event_channel(record: &Value) -> Option<u16> {
    fn parse_ch(v: &Value) -> Option<u16> {
        if let Some(n) = v.as_u64() {
            return u16::try_from(n).ok().filter(|&c| c > 0);
        }
        if let Some(s) = v.as_str() {
            return s.trim().parse::<u16>().ok().filter(|&c| c > 0);
        }
        None
    }

    let params = record.get("parameters");
    params
        .and_then(|p| p.get("CHANNEL"))
        .and_then(|c| c.get("id").or_else(|| c.get("name")))
        .and_then(parse_ch)
        .or_else(|| {
            params
                .and_then(|p| p.get("FROM_CHANNEL"))
                .and_then(|c| c.get("id").or_else(|| c.get("name")))
                .and_then(parse_ch)
        })
        .or_else(|| record.get("channel").and_then(parse_ch))
}

/// Longitudinal DFS radar recurrence over `events/all.jsonl`.
///
/// Counts `StreamLine::Event` records whose `record.key` contains `"RADAR"` or
/// `"DFS"` (case-insensitive), grouped by `(device_mac, channel_opt)`. Fires at
/// `>= 2` hits (`Info`) and `>= 3` hits (`Warn`). Emits `Indeterminate` when
/// `events` is `None` (no `all.jsonl` on disk or unreadable — absent, not clean).
pub fn dfs_radar_recurring(
    report: &mut CheckReport,
    events: Option<&crate::events::FilteredEventStream>,
    names: &BTreeMap<String, String>,
) {
    let Some(stream) = events else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_DFS_RADAR_RECURRING,
            subject: Some(Subject::Site {
                scope: "events".to_string(),
            }),
            reason: "events/all.jsonl is absent or unreadable — recurring DFS radar history \
                     unknowable (absent, not clean)"
                .to_string(),
        });
        return;
    };

    report.rules_evaluated.insert(RULE_DFS_RADAR_RECURRING);

    struct RadarHit {
        ts_ms: u64,
        id: String,
        key: String,
    }

    let mut grouped: BTreeMap<(String, Option<u16>), Vec<RadarHit>> = BTreeMap::new();
    for line in &stream.events {
        let crate::events::StreamLine::Event {
            id, ts_ms, record, ..
        } = line
        else {
            continue;
        };
        let Some(key) = record.get("key").and_then(Value::as_str) else {
            continue;
        };
        let upper = key.to_ascii_uppercase();
        if !upper.contains("RADAR") && !upper.contains("DFS") {
            continue;
        }
        let mac = extract_event_device_mac(record);
        let ch = extract_event_channel(record);
        grouped.entry((mac, ch)).or_default().push(RadarHit {
            ts_ms: *ts_ms,
            id: id.clone(),
            key: key.to_string(),
        });
    }

    for ((device_mac, channel_opt), mut hits) in grouped {
        if hits.len() < 2 {
            continue;
        }
        hits.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
        let count = hits.len();
        let severity = if count >= 3 {
            Severity::Warn
        } else {
            Severity::Info
        };
        let (Some(first), Some(last)) = (hits.first(), hits.last()) else {
            continue;
        };
        let first_ts = first.ts_ms;
        let last_ts = last.ts_ms;
        let ch_desc = channel_opt
            .map(|c| format!("channel {c}"))
            .unwrap_or_else(|| "unspecified channel".to_string());
        let distinct_keys: BTreeSet<&str> = hits.iter().map(|h| h.key.as_str()).collect();
        let keys_joined: String = distinct_keys.into_iter().collect::<Vec<_>>().join(", ");
        let recent_ts: String = hits
            .iter()
            .rev()
            .take(5)
            .map(|h| crate::quiet::fmt_utc_ms(h.ts_ms))
            .collect::<Vec<_>>()
            .join(", ");

        let mut rest = vec![
            Evidence::at(
                "window span",
                format!(
                    "{} .. {}",
                    crate::quiet::fmt_utc_ms(first_ts),
                    crate::quiet::fmt_utc_ms(last_ts)
                ),
                "events/all",
            ),
            Evidence::at("event keys", keys_joined, "events/all"),
            Evidence::at("recent timestamps", recent_ts, "events/all"),
            Evidence::at(
                "severity thresholds",
                "Info at >= 2 hits; Warn at >= 3 hits per (device, channel)".to_string(),
                "check",
            ),
        ];
        if stream.gaps > 0 {
            rest.push(Evidence::at(
                "stream retention gaps",
                format!(
                    "{} gap record(s) in events/all.jsonl — observed hit count is a lower bound",
                    stream.gaps
                ),
                "events/all",
            ));
        }

        let subject = Subject::Device {
            mac: device_mac.clone(),
            name: names.get(&device_mac).cloned(),
        };

        report.findings.push(Finding::new(
            RULE_DFS_RADAR_RECURRING,
            SleClass::Governance,
            severity,
            Confidence::High,
            subject,
            format!(
                "{count} DFS/radar event(s) recorded on {ch_desc} between {} and {}. Each DFS \
                 radar detection triggers a mandatory 30-minute non-occupancy vacate and channel \
                 switch; recurring detections on the same channel indicate either a local radar \
                 emitter (weather, aviation, terminal Doppler) or recurring firmware false \
                 positives — and event testimony alone cannot distinguish them",
                crate::quiet::fmt_utc_ms(first_ts),
                crate::quiet::fmt_utc_ms(last_ts)
            ),
            Evidence::at(
                "dfs_radar_hits",
                format!("{count} hit(s) on {ch_desc}"),
                "events/all",
            ),
            rest,
            "move this AP's 5 GHz radio to a non-DFS UNII-1 (36-48) or UNII-3 (149-161) channel \
             and confirm zero radar/DFS vacate events over the same calendar span; if vacates \
             cease on non-DFS spectrum, DFS radar detections were driving the channel churn"
                .to_string(),
        ));
    }
}

pub(super) const RULE_WLAN_ROAMING_ASSISTANT: &str = "governance.wlan_roaming_assistant_active";
pub(super) const RULE_WLAN_PROTOCOL_HYGIENE: &str = "governance.wlan_protocol_hygiene";
pub(super) const RULE_FIRMWARE_SKEW: &str = "governance.firmware_skew";

fn wlan_label(w: &crate::fields::WlanConfig) -> String {
    w.name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| w.id.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .unwrap_or("(unnamed-ssid)")
        .to_string()
}

/// Canonical band set (`"2g"`, `"5g"`, `"6g"`) served by a WLAN row.
///
/// Prefers `wlan_bands` when present, falling back to `wlan_band`. Returns an
/// empty set when both are absent — never invents bands (Rule 3).
fn wlan_band_set(w: &crate::fields::WlanConfig) -> BTreeSet<&'static str> {
    let mut out = BTreeSet::new();
    let mut push_token = |tok: &str| match tok.trim().to_ascii_lowercase().as_str() {
        "2g" | "ng" | "2.4g" => {
            out.insert("2g");
        }
        "5g" | "na" => {
            out.insert("5g");
        }
        "6g" | "6e" => {
            out.insert("6g");
        }
        "both" => {
            out.insert("2g");
            out.insert("5g");
        }
        _ => {}
    };
    if let Some(bands) = &w.wlan_bands {
        for b in bands {
            push_token(b);
        }
    } else if let Some(band) = &w.wlan_band {
        push_token(band);
    }
    out
}

/// Predicate over newest `rest_wlanconf`: report enabled SSIDs that have
/// SSID-level Roaming Assistant enabled on any band (`ng` / `na` / `6e`).
pub(super) fn rule_wlan_roaming_assistant_active(
    responses: &Map<String, Value>,
    report: &mut CheckReport,
) {
    let Some(wlans) = crate::fields::wlans(responses) else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_WLAN_ROAMING_ASSISTANT,
            subject: None,
            reason: "rest/wlanconf absent from this snapshot — SSID-level roaming assistant \
                     state unknowable (absent, not clean)"
                .to_string(),
        });
        return;
    };
    let unknown_enabled_count = wlans.iter().filter(|w| w.enabled.is_none()).count();
    let enabled: Vec<&crate::fields::WlanConfig> =
        wlans.iter().filter(|w| w.enabled == Some(true)).collect();
    if unknown_enabled_count > 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_WLAN_ROAMING_ASSISTANT,
            subject: Some(Subject::Site {
                scope: "wlan".to_string(),
            }),
            reason: format!(
                "{unknown_enabled_count} SSID(s) in rest/wlanconf carried absent `enabled` \
                 state — skipped rather than assumed enabled (rule 3)"
            ),
        });
    }
    if enabled.is_empty() {
        if unknown_enabled_count == 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WLAN_ROAMING_ASSISTANT,
                subject: Some(Subject::Site {
                    scope: "wlan".to_string(),
                }),
                reason: "rest/wlanconf carried 0 enabled SSIDs (enabled == true) — SSID-level \
                         roaming assistant state unknowable (empty is not clean)"
                    .to_string(),
            });
        }
        return;
    }

    report.rules_evaluated.insert(RULE_WLAN_ROAMING_ASSISTANT);

    for w in enabled {
        let label = wlan_label(w);
        let bands = [
            (
                "2.4 GHz",
                "ng",
                w.roaming_assistant_ng_enabled,
                w.roaming_assistant_ng_rssi,
            ),
            (
                "5 GHz",
                "na",
                w.roaming_assistant_na_enabled,
                w.roaming_assistant_na_rssi,
            ),
            (
                "6 GHz",
                "6e",
                w.roaming_assistant_6e_enabled,
                w.roaming_assistant_6e_rssi,
            ),
        ];
        for (band_label, band_key, is_enabled, rssi) in bands {
            if is_enabled != Some(true) {
                continue;
            }
            let rssi_str = rssi
                .map(|v| format!("{:.0} dBm", v.value()))
                .unwrap_or_else(|| "unset".to_string());
            report.findings.push(Finding::new(
                RULE_WLAN_ROAMING_ASSISTANT,
                SleClass::Governance,
                Severity::Info,
                Confidence::High,
                Subject::Site {
                    scope: format!("wlan:{label}"),
                },
                format!(
                    "SSID {label:?} has Roaming Assistant active on {band_label} \
                     (roaming_assistant_{band_key}_enabled = true, threshold {rssi_str}). \
                     Unlike per-radio `min_rssi_enabled` (governance.min_rssi_active), this \
                     SSID-level policy issues BTM/deauth kicks across every AP serving {label:?}; \
                     clients with no stronger neighbor AP can enter repeated disconnect/reconnect \
                     loops"
                ),
                Evidence::at(
                    format!("wlan[{label}].roaming_assistant_{band_key}_enabled"),
                    "true".to_string(),
                    "rest_wlanconf",
                ),
                vec![
                    Evidence::at(
                        format!("wlan[{label}].roaming_assistant_{band_key}_rssi"),
                        rssi_str.clone(),
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        "scope",
                        format!(
                            "SSID-wide across all APs serving {label:?}; compounds any per-radio \
                             min_rssi_enabled setting"
                        ),
                        "rest_wlanconf",
                    ),
                ],
                format!(
                    "disable roaming_assistant_{band_key}_enabled on SSID {label:?} and compare \
                     client disconnect/ping-pong rates in `events/all.jsonl` — if edge clients \
                     remain stably associated without elevated retries, the SSID-level kick \
                     threshold ({rssi_str}) was unnecessary or overly aggressive"
                ),
            ));
        }
    }
}

/// Predicate over newest `rest_wlanconf`: check enabled SSIDs for 5 concrete,
/// sourced 802.11 protocol hygiene conditions.
pub(super) fn rule_wlan_protocol_hygiene(responses: &Map<String, Value>, report: &mut CheckReport) {
    let Some(wlans) = crate::fields::wlans(responses) else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_WLAN_PROTOCOL_HYGIENE,
            subject: None,
            reason: "rest/wlanconf absent from this snapshot — WLAN protocol hygiene unknowable \
                     (absent, not clean)"
                .to_string(),
        });
        return;
    };
    let unknown_enabled_count = wlans.iter().filter(|w| w.enabled.is_none()).count();
    let enabled: Vec<&crate::fields::WlanConfig> =
        wlans.iter().filter(|w| w.enabled == Some(true)).collect();
    if unknown_enabled_count > 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_WLAN_PROTOCOL_HYGIENE,
            subject: Some(Subject::Site {
                scope: "wlan".to_string(),
            }),
            reason: format!(
                "{unknown_enabled_count} SSID(s) in rest/wlanconf carried absent `enabled` \
                 state — skipped rather than assumed enabled (rule 3)"
            ),
        });
    }
    if enabled.is_empty() {
        if unknown_enabled_count == 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WLAN_PROTOCOL_HYGIENE,
                subject: Some(Subject::Site {
                    scope: "wlan".to_string(),
                }),
                reason: "rest/wlanconf carried 0 enabled SSIDs (enabled == true) — WLAN protocol \
                         hygiene unknowable (empty is not clean)"
                    .to_string(),
            });
        }
        return;
    }

    report.rules_evaluated.insert(RULE_WLAN_PROTOCOL_HYGIENE);

    // (a) SSID count bloat: >= 4 enabled SSIDs on any band (2g / 5g / 6g).
    let mut ssids_per_band: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    for w in &enabled {
        let label = wlan_label(w);
        for band in wlan_band_set(w) {
            ssids_per_band.entry(band).or_default().push(label.clone());
        }
    }
    for (band, names) in &ssids_per_band {
        if names.len() >= 4 {
            report.findings.push(Finding::new(
                RULE_WLAN_PROTOCOL_HYGIENE,
                SleClass::Governance,
                Severity::Info,
                Confidence::High,
                Subject::Site {
                    scope: format!("wlan:band:{band}"),
                },
                format!(
                    "{} enabled SSIDs are configured on the {band} band ({}). Each broadcast \
                     SSID transmits 802.11 management beacons every 102.4 ms at the lowest basic \
                     rate on every AP serving it, inflating fixed beacon airtime overhead \
                     (Sourced: 802.11 beacon overhead guidance recommends keeping active SSIDs \
                     below 4 per band)",
                    names.len(),
                    names.join(", ")
                ),
                Evidence::at(
                    format!("enabled_ssids[{band}]"),
                    format!("{} ({})", names.len(), names.join(", ")),
                    "rest_wlanconf",
                ),
                vec![Evidence::at(
                    "hygiene check",
                    "ssid_count_bloat (>= 4 enabled SSIDs on one band)".to_string(),
                    "check",
                )],
                format!(
                    "verify AP-group scoping (`ap_group_ids`) restricts every physical AP to < 4 \
                     active {band} VAPs, or consolidate SSIDs via VLAN/PPSK and confirm reduced \
                     self-TX beacon airtime"
                ),
            ));
        }
    }

    for w in &enabled {
        let label = wlan_label(w);
        let bands = wlan_band_set(w);
        let serves_2g = bands.contains("2g");
        let serves_5g = bands.contains("5g");

        // (b) Legacy 802.11b rates left enabled on 2.4 GHz.
        if serves_2g
            && (w.minrate_ng_enabled == Some(false)
                || (w.minrate_ng_enabled == Some(true)
                    && w.minrate_ng_data_rate_kbps.is_some_and(|r| r < 6000)))
        {
            let rate_str = w
                .minrate_ng_data_rate_kbps
                .map(|r| format!("{r} kbps"))
                .unwrap_or_else(|| "unset".to_string());
            report.findings.push(Finding::new(
                RULE_WLAN_PROTOCOL_HYGIENE,
                SleClass::Governance,
                Severity::Info,
                Confidence::High,
                Subject::Site {
                    scope: format!("wlan:{label}"),
                },
                format!(
                    "SSID {label:?} leaves legacy 802.11b rates enabled on 2.4 GHz \
                     (minrate_ng_enabled = {}, minrate_ng_data_rate_kbps = {rate_str}). Below \
                     6000 kbps (6 Mbps OFDM), management beacons and broadcast frames transmit \
                     at slow 1-2 Mbps CCK/DSSS rates, consuming disproportionate 2.4 GHz airtime \
                     and extending sticky cell boundaries (Sourced)",
                    fmt_bool(w.minrate_ng_enabled)
                ),
                Evidence::at(
                    format!("wlan[{label}].minrate_ng_enabled"),
                    fmt_bool(w.minrate_ng_enabled),
                    "rest_wlanconf",
                ),
                vec![
                    Evidence::at(
                        format!("wlan[{label}].minrate_ng_data_rate_kbps"),
                        rate_str,
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        "hygiene check",
                        "legacy_80211b_rates (2.4 GHz minrate disabled or < 6000 kbps)".to_string(),
                        "check",
                    ),
                ],
                format!(
                    "check `stat/sta` for any 802.11b-only (`radio_proto == \"b\"`) or far-edge \
                     legacy clients on SSID {label:?}; if none depend on 1-5.5 Mbps CCK/DSSS \
                     rates, setting minrate_ng_enabled = true and minrate_ng_data_rate_kbps >= \
                     6000 reduces 802.11b beacon overhead (verify edge-client connectivity after \
                     any change)"
                ),
            ));
        }

        // (c) dtim == 1 on 2.4 GHz or 5 GHz.
        let mut dtim1_bands = Vec::new();
        if serves_2g && w.dtim_ng == Some(1) {
            dtim1_bands.push("2.4 GHz (dtim_ng = 1)");
        }
        if serves_5g && w.dtim_na == Some(1) {
            dtim1_bands.push("5 GHz (dtim_na = 1)");
        }
        if !dtim1_bands.is_empty() {
            let joined = dtim1_bands.join(", ");
            report.findings.push(Finding::new(
                RULE_WLAN_PROTOCOL_HYGIENE,
                SleClass::Governance,
                Severity::Info,
                Confidence::High,
                Subject::Site {
                    scope: format!("wlan:{label}"),
                },
                format!(
                    "SSID {label:?} has DTIM = 1 on {joined}. DTIM = 1 wakes battery-powered \
                     phones and IoT devices every 102.4 ms beacon interval instead of every \
                     307.2 ms at DTIM = 3, trading higher client wake frequency for lower \
                     multicast/broadcast delivery latency (Sourced: Apple/enterprise Wi-Fi \
                     guidance commonly recommends DTIM = 3 for battery-heavy workloads)"
                ),
                Evidence::at(
                    format!("wlan[{label}].dtim"),
                    joined.clone(),
                    "rest_wlanconf",
                ),
                vec![
                    Evidence::at(
                        format!("wlan[{label}].dtim_mode"),
                        w.dtim_mode.clone().unwrap_or_else(|| "unset".to_string()),
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        "hygiene check",
                        "dtim_1 (wakes sleeping clients every 102.4 ms vs DTIM = 3 battery/latency \
                         trade-off)"
                            .to_string(),
                        "check",
                    ),
                ],
                format!(
                    "verify whether latency-sensitive multicast/broadcast workloads or legacy IoT \
                     devices on SSID {label:?} depend on DTIM = 1; if not, raising DTIM from 1 to \
                     3 reduces client power-save wake frequency"
                ),
            ));
        }

        // (d) 802.11r without 802.11k.
        if w.fast_roaming_enabled == Some(true) && w.rrm_enabled == Some(false) {
            report.findings.push(Finding::new(
                RULE_WLAN_PROTOCOL_HYGIENE,
                SleClass::Governance,
                Severity::Info,
                Confidence::High,
                Subject::Site {
                    scope: format!("wlan:{label}"),
                },
                format!(
                    "SSID {label:?} enables 802.11r Fast Transition (fast_roaming_enabled = \
                     true) while 802.11k Radio Resource Management is disabled (rrm_enabled = \
                     false). Clients receive FT advertisements but lack AP-supplied 802.11k \
                     neighbor reports, so clients must rely on their own channel-cache or scan \
                     heuristics rather than AP-guided neighbor lists (Sourced)"
                ),
                Evidence::at(
                    format!("wlan[{label}].fast_roaming_enabled"),
                    "true".to_string(),
                    "rest_wlanconf",
                ),
                vec![
                    Evidence::at(
                        format!("wlan[{label}].rrm_enabled"),
                        "false".to_string(),
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        format!("wlan[{label}].bss_transition"),
                        fmt_bool(w.bss_transition),
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        "hygiene check",
                        "80211r_without_80211k (fast_roaming_enabled = true, rrm_enabled = false)"
                            .to_string(),
                        "check",
                    ),
                ],
                format!(
                    "enable rrm_enabled = true on SSID {label:?} (or disable fast_roaming_enabled \
                     if legacy clients fail FT handshakes) and compare roam scan latency and \
                     client roam-degradation events"
                ),
            ));
        }

        // (e) PMF required on WPA2-only: standing compatibility note (Info),
        //     requiring explicit wpa3_support == Some(false).
        if w.pmf_mode.as_deref() == Some("required")
            && w.wpa_mode.as_deref() == Some("wpa2")
            && w.wpa3_support == Some(false)
        {
            report.findings.push(Finding::new(
                RULE_WLAN_PROTOCOL_HYGIENE,
                SleClass::Governance,
                Severity::Info,
                Confidence::High,
                Subject::Site {
                    scope: format!("wlan:{label}"),
                },
                format!(
                    "SSID {label:?} enforces Protected Management Frames (pmf_mode = \"required\") \
                     on a WPA2-only SSID (wpa_mode = \"wpa2\", wpa3_support = false). Standing \
                     compatibility note: mandatory 802.11w MFP improves management-frame \
                     security but rejects legacy WPA2 clients that do not implement PMF (Sourced)"
                ),
                Evidence::at(
                    format!("wlan[{label}].pmf_mode"),
                    "required".to_string(),
                    "rest_wlanconf",
                ),
                vec![
                    Evidence::at(
                        format!("wlan[{label}].wpa_mode"),
                        "wpa2".to_string(),
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        format!("wlan[{label}].wpa3_support"),
                        "false".to_string(),
                        "rest_wlanconf",
                    ),
                    Evidence::at(
                        "hygiene check",
                        "pmf_required_wpa2_only (standing compatibility note for non-802.11w WPA2 \
                         clients)"
                            .to_string(),
                        "check",
                    ),
                ],
                format!(
                    "inspect `events/all.jsonl` and `vap_table.reasons_bar_chart` for 802.11w \
                     auth or association failures on SSID {label:?}; if all clients associate \
                     cleanly, mandatory PMF is functioning without compatibility issues (do not \
                     weaken pmf_mode without observed client auth failures)"
                ),
            ));
        }
    }
}

/// Detect firmware version skew across multiple devices of the same hardware
/// `model` in the newest `stat/device` snapshot.
///
/// Groups devices carrying both non-empty `model` and non-empty `version`
/// (firmware) by `model`. Emits one `Info`/`High` finding per model where
/// `>= 2` devices run `>= 2` distinct firmware versions. Different models
/// running different firmware versions are normal and never flagged.
pub(super) fn rule_firmware_skew(responses: &Map<String, Value>, report: &mut CheckReport) {
    let Some(devs) = crate::fields::devices(responses) else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_FIRMWARE_SKEW,
            subject: None,
            reason: "stat/device absent from this snapshot — firmware version skew unknowable"
                .to_string(),
        });
        return;
    };

    let mut by_model: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    let mut labeled_devices = 0usize;
    for dev in devs {
        let (Some(model), Some(version)) = (
            dev.model
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            dev.version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
        ) else {
            continue;
        };
        labeled_devices += 1;
        let label = match dev.name.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(name) => format!("{name} ({})", dev.mac),
            None => dev.mac.clone(),
        };
        by_model
            .entry(model.to_string())
            .or_default()
            .entry(version.to_string())
            .or_default()
            .push(label);
    }

    if labeled_devices == 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_FIRMWARE_SKEW,
            subject: None,
            reason: "no device in stat/device carries both `model` and `version` — firmware \
                     version skew unknowable (absent, not clean)"
                .to_string(),
        });
        return;
    }

    report.rules_evaluated.insert(RULE_FIRMWARE_SKEW);

    for (model, mut versions) in by_model {
        let total: usize = versions.values().map(Vec::len).sum();
        if total < 2 || versions.len() < 2 {
            continue;
        }
        let mut breakdown = Vec::with_capacity(versions.len());
        let mut evidence_rest = Vec::with_capacity(versions.len());
        for (ver, devices_list) in &mut versions {
            devices_list.sort();
            let joined = devices_list.join(", ");
            breakdown.push(format!("{ver} ({}: {joined})", devices_list.len()));
            evidence_rest.push(Evidence::at(
                format!("firmware[{model}][{ver}]"),
                format!("{} device(s): {joined}", devices_list.len()),
                "stat_device",
            ));
        }

        report.findings.push(Finding::new(
            RULE_FIRMWARE_SKEW,
            SleClass::Governance,
            Severity::Info,
            Confidence::High,
            Subject::Site {
                scope: format!("firmware:{model}"),
            },
            format!(
                "{total} devices of model {model:?} are running {} distinct firmware versions at \
                 snapshot time: {}. Mixed firmware on identical hardware can produce divergent \
                 roaming, DFS, or power-management behavior across the same site — or reflect an \
                 intentional staged/canary rollout",
                versions.len(),
                breakdown.join("; ")
            ),
            Evidence::at(
                format!("model[{model}].firmware_versions"),
                format!(
                    "{} distinct versions across {total} devices",
                    versions.len()
                ),
                "stat_device",
            ),
            evidence_rest,
            format!(
                "confirm whether the firmware split on model {model:?} is an intentional staged \
                 rollout or canary; if unintentional, align firmware versions across all {total} \
                 devices and verify `stat/device` reports one uniform version for {model:?}"
            ),
        ));
    }
}
