//! `check` — deterministic rules over one snapshot → findings. Pure: no
//! network, no clock, no randomness (I14); given the same snapshot it
//! produces the same output forever.
//!
//! A rule produces a FINDING, never a verdict (AGENTS.md): measured facts,
//! the evidence they rest on, and the observation that would refute them.
//! A rule whose inputs are missing emits Indeterminate with the reason —
//! "no findings" must mean "checked and clean," never "couldn't check" (I15).

use serde::Serialize;
use serde_json::Map;
use serde_json::Value;

mod ap_health;
mod governance;
mod rf;
mod roaming;
mod wan;

use crate::fields::{
    ClientRf, DeviceHealth, HealthSummary, Radio, VapTelemetry, clients, devices, health,
    optimizer, radios, vaps,
};
use ap_health::{
    DeviceRebootAcc, DeviceTempAcc, MeshBackhaulAcc, PortErrorsAcc, PortSpeedAcc, RULE_DEVICE_TEMP,
    RULE_POE_BUDGET, RULE_PORT_ERRORS_FLAPS, VapAnomaliesAcc, rule_cpu_elevated_from_acc,
    rule_poe_budget_high, rule_uplink_speed_below_max,
};
pub use ap_health::{RULE_MESH_BACKHAUL, mesh_flap_events};
use governance::{
    RULE_BAND_2G_OVERLAP_RISK, RULE_CHANNEL_AUTO, RULE_CLASSIFICATION_COVERAGE, RULE_FIRMWARE_SKEW,
    RULE_MIN_RSSI_ACTIVE, RULE_OPTIMIZER_STATE, RULE_TX_POWER_AUTO_OR_MAX,
    RULE_TX_POWER_BAND_IMBALANCE, RULE_WIDTH_NOT_IN_EFFECT, RULE_WLAN_PROTOCOL_HYGIENE,
    RULE_WLAN_ROAMING_ASSISTANT, rule_band_2g_overlap_risk, rule_channel_auto,
    rule_channel_not_in_effect, rule_classification_coverage, rule_firmware_skew,
    rule_min_rssi_active, rule_optimizer_state, rule_tx_power_auto_or_max,
    rule_tx_power_band_imbalance, rule_width_not_in_effect, rule_wlan_protocol_hygiene,
    rule_wlan_roaming_assistant_active,
};
pub use governance::{RULE_CHANNEL_NOT_IN_EFFECT, RULE_DFS_RADAR_RECURRING, dfs_radar_recurring};
use rf::{
    AirtimeNotSelfAcc, ClientTxRetryAcc, RULE_AIRTIME_NOT_SELF, RULE_CLIENT_TX_RETRY_SUSTAINED,
    RULE_NEIGHBOR_CCI_STRONG, RULE_OWN_SITE_CHANNEL_OVERLAP, RULE_RADIO_TX_RETRY_SUSTAINED,
    RadioTxRetryAcc, rule_ap_retry_share_from_acc, rule_client_rate_from_acc,
    rule_client_signal_from_acc, rule_neighbor_cci_strong, rule_own_site_channel_overlap,
};
pub use roaming::{
    RULE_ROAMING_CLIENT_PING_PONG, RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED, roaming_event_rules,
};
use roaming::{RoamingStaSurfaceCounts, rule_roaming_alternate_ap_from_acc};
use wan::WanHealthAcc;
pub use wan::{RULE_WAN_HEALTH, wan_event_health};

/// Output-contract version for the JSON rendering. Anything a script might
/// parse — field names, severity spellings, exit codes — changes only with
/// this number.
pub const CHECK_SCHEMA: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warn,
    Critical,
}

/// How directly the evidence supports the finding. `High` = read straight
/// from config/state with no inference; `Medium` = derived with stated
/// assumptions or with a known benign explanation in play; `Low` =
/// correlational. (A chain over an unattributed change is correlation.)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

/// Finding class, borrowed from the service-level taxonomy that enterprise
/// Wi-Fi vendors use (coverage, capacity, throughput, roaming, AP health)
/// plus classes of our own. A variant is added by the first rule that
/// constructs it, not declared ahead of use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SleClass {
    /// Can the client actually move data.
    Throughput,
    /// Can the client hear, and be heard, well enough.
    Coverage,
    /// Borrowed SLE row, occupied here by an addition of ours: a historical
    /// alternate-AP signal candidate that explicitly is not a roaming verdict.
    Roaming,
    Governance,
    /// Channel utilization, client count, client usage, width versus reuse.
    Capacity,
    /// Wired and physical link health, device CPU baseline excursions, and
    /// observed reboots.
    ApHealth,
    /// A finding about the INSTRUMENT rather than the network. Kept out of
    /// the classes above so that a self-report never counts as coverage of
    /// anyone's Wi-Fi.
    Meta,
}

/// What a finding is about. Vendor identifiers, never invented ones.
/// Client, device and site subjects arrive with the rules that produce them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Subject {
    Radio {
        device_mac: String,
        device_name: Option<String>,
        radio: Option<String>,
        band: Option<String>,
    },
    /// One device, by the vendor's own identifier. Distinct from `Site`: if a
    /// per-AP finding were carried as a site-scoped subject, a
    /// `[[context]] match = "site"` rule written to annotate the deployment as
    /// a whole would also accept every per-AP warning and change the exit
    /// code.
    Device { mac: String, name: Option<String> },
    /// One CLIENT, by MAC. Distinct from `Device` on purpose, and the deletion
    /// test was applied: it costs a variant, a render arm and a context arm, and
    /// the alternative is calling a guest's phone a "Device" in output where
    /// every other use of that word means UniFi hardware we manage.
    ///
    /// The distinction is not cosmetic — it is actionability. An AP is something
    /// the operator can move, re-channel or replace; a client mostly is not, and
    /// a finding about one is advice about the other's environment. An operator
    /// muting "all my APs" must not thereby mute their clients. If this variant
    /// never earns that, delete it and fold into `Device`.
    Client { mac: String, name: Option<String> },
    /// The deployment itself: a site-wide setting, or the tool's own coverage.
    /// One variant, not one per scope, because a per-surface breakdown is
    /// evidence rather than identity.
    Site {
        /// Scope within the site, e.g. `"radio_ai"` or `"classification"`.
        /// A string because an enum of our own rule scopes would be a
        /// hand-maintained table of our own names.
        scope: String,
    },
}

/// One measurement a finding rests on: what was read (in the vendor's own
/// indexed spelling where the index is known — I18a), its value as the
/// vendor spelled it, and which endpoint carried it. Self-describing in the
/// output: a consumer must not need side channels to know where a number
/// came from.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub name: String,
    pub value: String,
    pub source: String,
}

impl Evidence {
    /// Three owned strings at every call site is noise; this is the only
    /// abbreviation and it invents nothing.
    fn at(name: impl Into<String>, value: impl Into<String>, source: &str) -> Self {
        Evidence {
            name: name.into(),
            value: value.into(),
            source: source.to_string(),
        }
    }
}

mod finding {
    use serde::Serialize;

    use super::{Confidence, Evidence, Severity, SleClass, Subject};

    /// A finding: facts plus falsifier, no verdict (T4/I13).
    ///
    /// I13 ("a finding with an empty evidence list cannot be constructed") is
    /// structurally enforced by sealing `Finding` inside a private inner module
    /// with a private `evidence` field: neither external callers nor rules
    /// inside `check` can spell a `Finding { ... }` literal directly, so every
    /// `Finding` must pass through [`Finding::new`], which demands a first
    /// piece of evidence and asserts a non-empty falsifier (T4).
    ///
    /// ```compile_fail
    /// // E0451: field `evidence` of struct `Finding` is private — the empty-
    /// // evidence literal has no spelling outside the defining module.
    /// use uniscope::check::{Confidence, Finding, Severity, SleClass, Subject};
    /// let f = Finding {
    ///     rule: "x",
    ///     sle: SleClass::Governance,
    ///     severity: Severity::Info,
    ///     confidence: Confidence::High,
    ///     subject: Subject::Radio {
    ///         device_mac: "m".into(), device_name: None, radio: None, band: None,
    ///     },
    ///     summary: String::new(),
    ///     evidence: vec![],
    ///     falsifier: String::new(),
    /// };
    /// ```
    #[derive(Debug, Clone, Serialize)]
    pub struct Finding {
        pub rule: &'static str,
        pub sle: SleClass,
        pub severity: Severity,
        pub confidence: Confidence,
        pub subject: Subject,
        /// One sentence of measured fact. What the data says — not what it means.
        pub summary: String,
        evidence: Vec<Evidence>,
        /// The specific observation that would prove this finding wrong (T4).
        /// Not a confidence score: a measurement someone could actually take.
        pub falsifier: String,
        /// What the operator told us about this subject (`[[context]]`). Applied
        /// after the rules run, never before: a note may change what a finding
        /// MEANS to a person, and must not change whether the rule fired.
        #[serde(skip_serializing_if = "Option::is_none")]
        pub context: Option<String>,
        /// The operator has accepted this state. The finding still prints with full
        /// severity; it stops driving the exit code. Informing without nagging is
        /// the whole difference between an instrument and a nag.
        // Serialize-only struct: no serde default needed, so none is claimed.
        #[serde(skip_serializing_if = "std::ops::Not::not")]
        pub accepted: bool,
    }

    impl Finding {
        #[allow(clippy::too_many_arguments)] // the invariant IS the arity: evidence_first is I13
        pub fn new(
            rule: &'static str,
            sle: SleClass,
            severity: Severity,
            confidence: Confidence,
            subject: Subject,
            summary: String,
            evidence_first: Evidence,
            evidence_rest: Vec<Evidence>,
            falsifier: String,
        ) -> Finding {
            assert!(
                !falsifier.trim().is_empty(),
                "I13/T4: a finding requires a non-empty falsifier"
            );
            let mut evidence = vec![evidence_first];
            evidence.extend(evidence_rest);
            Finding {
                rule,
                sle,
                severity,
                confidence,
                subject,
                summary,
                evidence,
                falsifier,
                // Presentation, applied by `apply_context` after the rules run:
                // a note may change what a finding MEANS to a person and must not
                // change whether the rule fired.
                context: None,
                accepted: false,
            }
        }

        pub fn evidence(&self) -> &[Evidence] {
            &self.evidence
        }

        pub fn add_evidence(&mut self, ev: Evidence) {
            self.evidence.push(ev);
        }
    }
}

pub use finding::Finding;

/// A rule that could not run or could not evaluate a subject: a first-class
/// result, never silence (I15). The reason names what was missing, derived
/// from context — entity kind, fetch outcome — not from a maintained table.
#[derive(Debug, Clone, Serialize)]
pub struct Indeterminate {
    pub rule: &'static str,
    pub subject: Option<Subject>,
    pub reason: String,
}

/// Which snapshot a report speaks about. Findings say things like
/// "operating on 44 at snapshot time"; without this anchor that indexical
/// has no referent for a machine consumer (I11's lesson, aimed at output).
#[derive(Debug, Clone, Serialize)]
pub struct SnapshotAnchor {
    pub stamp: String,
    pub integrity_hash: String,
    pub site: String,
    /// `None` ⇐ the snapshot itself was taken under an unavailable clock.
    pub collected_at_ms: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CorpusInterval {
    pub duration_ms: u64,
    pub after_ms: u64,
    pub before_ms: u64,
}

/// The evidence horizon shared by human and machine `check` output.
#[derive(Debug, Clone, Serialize)]
pub struct CheckCorpus {
    pub readable_snapshots: usize,
    pub unreadable_snapshots: usize,
    pub first_snapshot_stamp: String,
    pub last_snapshot_stamp: String,
    pub clocked_snapshots: usize,
    pub first_clock_ms: Option<u64>,
    pub last_clock_ms: Option<u64>,
    /// `None` when unreadable or clockless artifacts make the axis incomplete.
    pub intervals: Option<usize>,
    pub median_interval_ms: Option<u64>,
    /// Longest-first and capped; `None` when the time axis is incomplete.
    pub longest_intervals: Option<Vec<CorpusInterval>>,
    /// The longest omitted interval, absent when the list is complete.
    pub longest_unshown_interval_ms: Option<u64>,
}

#[derive(Debug, Default, Serialize)]
pub struct CheckReport {
    /// Rule ids that ACTUALLY RAN against this log, recorded by the rules
    /// themselves rather than inferred.
    ///
    /// `check --list-rules` is a capability manifest: it prints identically
    /// against a log that does not exist, so it cannot say what was checked.
    /// This field is the execution record.
    pub rules_evaluated: std::collections::BTreeSet<&'static str>,
    pub schema: u32,
    /// Filled by the runner that knows which artifact it loaded; `run_rules`
    /// itself is anchor-agnostic (pure over responses).
    pub snapshot: Option<SnapshotAnchor>,
    /// Filled by the CLI runner that loads and orders the artifact corpus.
    pub corpus: Option<CheckCorpus>,
    pub findings: Vec<Finding>,
    pub indeterminate: Vec<Indeterminate>,
}

/// Run every registered rule over one snapshot's raw responses. Decode
/// happens once, here; rules stay pure functions over typed inputs.
/// Run every registered rule over one snapshot's raw responses.
///
/// Takes the RULESET because classification is data, not code (I22), and one
/// rule reports how much of the device object that data actually has an opinion
/// about (I25). Rules stay pure functions over typed inputs; decode happens
/// once, here.
pub const RULE_COLLECTOR_STALE: &str = "governance.collector_behind_binary";
pub const RULE_COLLECTOR_TRANSPORT_FAILURES: &str = "governance.collector_transport_failures";

/// Trailing run window evaluated by [`collector_transport_health`].
const RECENT_COLLECTOR_RUNS_WINDOW: usize = 50;

/// Evaluate the append-only `collector_runs.jsonl` ledger for recurring
/// collection or transport failures.
///
/// Pure over its inputs: returns `None` when no failures and no malformed lines
/// appear in the recent window. Emits `Severity::Info` when the recent failure
/// rate is strictly below 10% (or only malformed torn-write lines appear), and
/// `Severity::Warn` when the failure rate is at or above 10%.
pub fn collector_transport_health(
    runs: &[crate::events::CollectorRun],
    unparsable: usize,
) -> Option<Finding> {
    let recent = if runs.len() > RECENT_COLLECTOR_RUNS_WINDOW {
        &runs[runs.len() - RECENT_COLLECTOR_RUNS_WINDOW..]
    } else {
        runs
    };
    let total = recent.len();
    let failed = recent.iter().filter(|r| !r.ok).count();

    if failed == 0 && unparsable == 0 {
        return None;
    }

    if failed == 0 {
        return Some(Finding::new(
            RULE_COLLECTOR_TRANSPORT_FAILURES,
            SleClass::Meta,
            Severity::Info,
            Confidence::High,
            Subject::Site {
                scope: "collector".to_string(),
            },
            format!(
                "collector_runs.jsonl contains {unparsable} malformed line(s) across {total} \
                 readable recent run(s) (0 failed) — torn-write or corruption evidence that \
                 cannot be read as a clean run"
            ),
            Evidence::at(
                "malformed_lines",
                format!(
                    "{unparsable} unparsable line(s); {total} readable recent run(s), 0 failed"
                ),
                "collector_runs.jsonl",
            ),
            Vec::new(),
            "inspect `collector_runs.jsonl` for truncated lines from an interrupted collect run \
             and verify subsequent runs append clean JSON records"
                .to_string(),
        ));
    }

    let severity = if failed * 10 >= total {
        Severity::Warn
    } else {
        Severity::Info
    };
    let pct = (failed as f64 * 100.0) / total as f64;
    let last_failed = recent.iter().rev().find(|r| !r.ok).expect("failed > 0");
    let clean_error: String = last_failed
        .error
        .as_deref()
        .unwrap_or("(no error message recorded)")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let last_at = last_failed
        .ts_ms
        .map(crate::quiet::fmt_utc_ms)
        .unwrap_or_else(|| "clock-unavailable".to_string());

    let mut rest = vec![
        Evidence::at(
            "last_error",
            format!("mode={} at {last_at}: {clean_error}", last_failed.mode),
            "collector_runs.jsonl",
        ),
        Evidence::at(
            "severity_threshold",
            "info below 10% failure rate; warn at or above 10% over the recent run window"
                .to_string(),
            "check",
        ),
    ];
    if unparsable > 0 {
        rest.push(Evidence::at(
            "malformed_lines",
            format!(
                "{unparsable} unparsable line(s) in collector_runs.jsonl (torn-write evidence)"
            ),
            "collector_runs.jsonl",
        ));
    }

    Some(Finding::new(
        RULE_COLLECTOR_TRANSPORT_FAILURES,
        SleClass::Meta,
        severity,
        Confidence::High,
        Subject::Site {
            scope: "collector".to_string(),
        },
        format!(
            "{failed} of {total} recent collector run(s) failed ({pct:.1}% over the last {total} \
             of {} recorded runs). Failed runs leave gaps in the log that snapshot rules cannot \
             distinguish from quiet intervals; last error: {clean_error}",
            runs.len()
        ),
        Evidence::at(
            "failure_rate",
            format!(
                "{failed} of {total} recent run(s) failed ({pct:.1}%; window: last {total} of {} recorded)",
                runs.len()
            ),
            "collector_runs.jsonl",
        ),
        rest,
        "run `collect --snapshot` manually against the controller and confirm exit 0 with \
         consecutive `ok: true` records in `collector_runs.jsonl` — if manual runs succeed while \
         scheduled runs fail, the fault lies in the scheduler environment (keychain lock, PATH, \
         or sleep/wake) rather than the controller"
            .to_string(),
    ))
}

/// Does the log's newest snapshot come from a collector that knew about every
/// surface this binary plans? A separate entry point rather than another
/// positional parameter on `run_rules`, because it reads the snapshot's
/// REACHABILITY MATRIX rather than its responses — a different input.
///
/// Without this a collector older than the binary reading its log goes
/// unnoticed: endpoints can be registered, tested and documented, and
/// never collected once, while every command reports success. A flight
/// recorder has to be able to report on its own recorder.
///
/// The signal is the ENDPOINT SET, deliberately not the schema version:
/// an endpoint can be added without a schema bump, so a schema comparison
/// would stay silent through exactly the failure this is meant to catch.
/// The registry is closed and its size is pinned by a contract test, so the
/// planned set is knowable without a hand-maintained table.
pub fn collector_coverage(snapshot: &crate::log::Snapshot) -> Option<Finding> {
    let recorded: std::collections::BTreeSet<&str> = snapshot
        .fetches
        .iter()
        .map(|f| f.endpoint.as_str())
        .collect();
    let planned: std::collections::BTreeSet<&'static str> = crate::collect::snapshot_plan(Some(0))
        .into_iter()
        .map(|(e, _)| e.name())
        .collect();
    let missing: Vec<&str> = planned
        .iter()
        .filter(|e| !recorded.contains(*e))
        .copied()
        .collect();
    if missing.is_empty() {
        return None;
    }
    Some(Finding::new(
        RULE_COLLECTOR_STALE,
        SleClass::Meta,
        Severity::Warn,
        // High: this compares two SETS the binary can enumerate exactly. There
        // is no threshold, no window, and no vantage question — the only way it
        // is wrong is if the registry itself is wrong, which a contract test
        // pins.
        Confidence::High,
        Subject::Site {
            scope: "collector".to_string(),
        },
        format!(
            "the collector that wrote this snapshot recorded {} of the {} surfaces this binary plans. Absent: {}. Those surfaces are ABSENT from the snapshot, which is not the same fact as the endpoint returning nothing — a rule reading them cannot tell \"not collected\" from \"collected and empty\" unless it is told, and this is the telling",
            planned.len() - missing.len(),
            planned.len(),
            missing.join(", ")
        ),
        // Counted within the PLANNED set only. `recorded` also holds
        // surfaces outside the snapshot plan (site resolution), so a raw
        // "9 recorded vs 10 planned, 2 missing" does not add up for a reader
        // and invites the conclusion that the rule miscounted.
        Evidence::at(
            "coverage",
            format!(
                "{} of {} planned surfaces present ({} records total, including surfaces outside the snapshot plan)",
                planned.len() - missing.len(),
                planned.len(),
                recorded.len()
            ),
            "snapshot.fetches",
        ),
        vec![
            Evidence::at(
                "collector",
                format!(
                    "snapshot says {:?}; this binary is {:?}",
                    snapshot.collector,
                    env!("CARGO_PKG_VERSION")
                ),
                "snapshot.collector",
            ),
            // The version string is NOT the signal, and saying so stops a
            // reader trusting it: the crate version is the same for every
            // commit between two releases.
            // The two signals answer different questions and neither subsumes
            // the other. The stamp says WHICH binary, always and definitively.
            // The endpoint set says WHETHER IT MATTERS, and names what is
            // missing. A revision differs on every commit, including ones a
            // snapshot cannot see; a surface can go missing without the binary
            // changing at all (the clock-unavailable skip path).
            Evidence::at(
                "why the endpoint set and not the stamp",
                "the collector stamp identifies the build but not the consequence: two revisions differ on every commit, including ones that change nothing a snapshot can see. This rule names the surfaces actually absent."
                    .to_string(),
                "reasoned",
            ),
        ],
        format!(
            "re-run `collect --snapshot` with this binary and check that the new snapshot's reachability matrix names all {} planned surfaces. If it still does not, the collector is not the stale component and the plan itself is refusing them — read the matrix for the reason, which it records per surface",
            planned.len()
        ),
    ))
}

/// Every rule this binary can run, with what it needs and whether it is a
/// predicate over configuration or a statistic over a measurement series.
///
/// The absence of a finding about X does not prove X was checked. Without a
/// way to enumerate the rules, a reader cannot tell "a rule ran and stayed
/// quiet" from "no such rule exists" and has to treat every silence as
/// unclassified.
///
/// Derived from one list so it cannot drift from what `run_rules` actually
/// calls; a contract test pins that.
pub fn rule_catalog() -> Vec<RuleInfo> {
    vec![
        // Governance & WLAN
        RuleInfo {
            id: RULE_CHANNEL_AUTO,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_CHANNEL_NOT_IN_EFFECT,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_WIDTH_NOT_IN_EFFECT,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_TX_POWER_AUTO_OR_MAX,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_TX_POWER_BAND_IMBALANCE,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_BAND_2G_OVERLAP_RISK,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_MIN_RSSI_ACTIVE,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_WLAN_ROAMING_ASSISTANT,
            kind: RuleKind::Predicate,
            needs: "rest_wlanconf",
        },
        RuleInfo {
            id: RULE_WLAN_PROTOCOL_HYGIENE,
            kind: RuleKind::Predicate,
            needs: "rest_wlanconf",
        },
        RuleInfo {
            id: RULE_OPTIMIZER_STATE,
            kind: RuleKind::Predicate,
            needs: "get_setting",
        },
        RuleInfo {
            id: RULE_FIRMWARE_SKEW,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_DFS_RADAR_RECURRING,
            kind: RuleKind::Measurement,
            needs: "events/all",
        },
        RuleInfo {
            id: RULE_COLLECTOR_STALE,
            kind: RuleKind::Predicate,
            needs: "snapshot.fetches",
        },
        RuleInfo {
            id: RULE_COLLECTOR_TRANSPORT_FAILURES,
            kind: RuleKind::Predicate,
            needs: "collector_runs.jsonl",
        },
        // Capacity & Interference
        RuleInfo {
            id: RULE_OWN_SITE_CHANNEL_OVERLAP,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_NEIGHBOR_CCI_STRONG,
            kind: RuleKind::Predicate,
            needs: "stat_device, stat_rogueap",
        },
        RuleInfo {
            id: RULE_AP_RETRY_SHARE,
            kind: RuleKind::Measurement,
            needs: "report_hourly_ap",
        },
        RuleInfo {
            id: RULE_RADIO_TX_RETRY_SUSTAINED,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_AIRTIME_NOT_SELF,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        // Coverage & Throughput
        RuleInfo {
            id: RULE_CLASSIFICATION_COVERAGE,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_CLIENT_SIGNAL,
            kind: RuleKind::Measurement,
            needs: "report_hourly_user",
        },
        RuleInfo {
            id: RULE_CLIENT_RATE,
            kind: RuleKind::Measurement,
            needs: "stat_sta",
        },
        RuleInfo {
            id: RULE_CLIENT_TX_RETRY_SUSTAINED,
            kind: RuleKind::Measurement,
            needs: "stat_sta",
        },
        // Roaming
        RuleInfo {
            id: RULE_ROAMING_ALTERNATE_AP,
            kind: RuleKind::Measurement,
            needs: "stat_sta",
        },
        RuleInfo {
            id: RULE_ROAMING_CLIENT_PING_PONG,
            kind: RuleKind::Measurement,
            needs: "events/all",
        },
        RuleInfo {
            id: RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED,
            kind: RuleKind::Measurement,
            needs: "events/all",
        },
        // AP & Wired Health
        RuleInfo {
            id: RULE_UPLINK_SPEED,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_POE_BUDGET,
            kind: RuleKind::Predicate,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_PORT_RENEGOTIATED,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_PORT_ERRORS_FLAPS,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_CPU_BASELINE,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_DEVICE_TEMP,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_DEVICE_REBOOT,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_VAP_ANOMALIES,
            kind: RuleKind::Measurement,
            needs: "stat_device",
        },
        RuleInfo {
            id: RULE_MESH_BACKHAUL,
            kind: RuleKind::Measurement,
            needs: "stat_device, events/all",
        },
        // WAN
        RuleInfo {
            id: RULE_WAN_HEALTH,
            kind: RuleKind::Measurement,
            needs: "stat_health, events/all",
        },
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleKind {
    /// Reads the newest snapshot only: a set value is exactly true at an
    /// instant, and history would report configuration no longer in force.
    Predicate,
    /// Reads a `Series` over the whole log (I27).
    Measurement,
}

#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub kind: RuleKind,
    /// The surface without which this rule cannot run.
    pub needs: &'static str,
}

/// Run every rule over the whole log. The newest entry must be LAST.
///
/// I27 in practice. Predicates read only `history.last()` — a set value is
/// exactly true at an instant, and an older snapshot would report configuration
/// no longer in force. Measurement rules see every entry, because a measurement
/// without historical grounding is not a measurement.
///
/// Buckets do not multiply: `series` keys them by start and takes the latest
/// sighting, so the same hour seen in 24 snapshots collapses to one point
/// carrying its settled value.
pub fn run_rules_over_log(
    history: &[crate::series::SeriesInput],
    ruleset: &crate::ruleset::Ruleset,
) -> CheckReport {
    run_rules_over_log_selected(history, ruleset, None)
}

/// Run either every rule (`selected: None`) or only the rule IDs in `selected`
/// over the log. Unselected rules do no work, emit no findings or
/// indeterminates, and do not enter `rules_evaluated`.
pub fn run_rules_over_log_selected(
    history: &[crate::series::SeriesInput],
    ruleset: &crate::ruleset::Ruleset,
    selected: Option<&std::collections::BTreeSet<&str>>,
) -> CheckReport {
    let Some(newest) = history.last() else {
        let mut report = CheckReport {
            schema: CHECK_SCHEMA,
            ..Default::default()
        };
        report.indeterminate.push(Indeterminate {
            rule: "check",
            subject: None,
            reason: "the log is empty — no snapshot to check, which is not the same as a network \
                     with nothing wrong"
                .to_string(),
        });
        return report;
    };
    let plan = CheckPlan::new(selected);
    let mut acc = CheckAccumulator::new(plan.clone());
    for input in history {
        acc.push(plan.extract_snapshot(input));
    }
    acc.finish(
        newest.stamp,
        newest.responses,
        newest.collected_at_ms,
        ruleset,
    )
}

pub fn run_rules(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    // The snapshot's own collection clock. Needed to tell a settled hourly
    // bucket from a partial one; absence propagates to `Indeterminate` rather
    // than being defaulted, because averaging a 7-minute sample in with 24 full
    // hours is the metrology error the hourly rules exist to avoid.
    collected_at_ms: Option<u64>,
) -> CheckReport {
    // The degenerate log: one entry. Kept because a caller holding a single
    // snapshot is a real case (fixtures, replay), and because it makes the
    // history-vs-no-history difference visible at the call site.
    let only = crate::series::SeriesInput {
        stamp: "this snapshot",
        integrity_hash: None,
        collected_at_ms,
        responses,
        fetches: &[],
    };
    run_rules_over_log_selected(&[only], ruleset, None)
}

/// Which longitudinal rules are active for a streaming `check` pass, and what
/// response surfaces historical (non-newest) snapshots must retain when loaded
/// through [`crate::log::SnapshotStore::load_filtered`].
#[derive(Clone)]
pub struct CheckPlan {
    selected: Option<std::collections::BTreeSet<String>>,
    ap_retry_share: bool,
    radio_tx_retry: bool,
    airtime_not_self: bool,
    client_signal: bool,
    client_rate: bool,
    client_tx_retry: bool,
    roaming_alt_ap: bool,
    port_renegotiated: bool,
    cpu_baseline: bool,
    device_reboot: bool,
    vap_anomalies: bool,
    port_errors_flaps: bool,
    mesh_backhaul: bool,
    device_temp: bool,
    wan_health: bool,
}

impl CheckPlan {
    pub fn new(selected: Option<&std::collections::BTreeSet<&str>>) -> Self {
        let want = |id: &str| selected.is_none_or(|s| s.contains(id));
        CheckPlan {
            selected: selected.map(|s| s.iter().map(|id| (*id).to_string()).collect()),
            ap_retry_share: want(RULE_AP_RETRY_SHARE),
            radio_tx_retry: want(RULE_RADIO_TX_RETRY_SUSTAINED),
            airtime_not_self: want(RULE_AIRTIME_NOT_SELF),
            client_signal: want(RULE_CLIENT_SIGNAL),
            client_rate: want(RULE_CLIENT_RATE),
            client_tx_retry: want(RULE_CLIENT_TX_RETRY_SUSTAINED),
            roaming_alt_ap: want(RULE_ROAMING_ALTERNATE_AP),
            port_renegotiated: want(RULE_PORT_RENEGOTIATED),
            cpu_baseline: want(RULE_CPU_BASELINE),
            device_reboot: want(RULE_DEVICE_REBOOT),
            vap_anomalies: want(RULE_VAP_ANOMALIES),
            port_errors_flaps: want(RULE_PORT_ERRORS_FLAPS),
            mesh_backhaul: want(RULE_MESH_BACKHAUL),
            device_temp: want(RULE_DEVICE_TEMP),
            wan_health: want(RULE_WAN_HEALTH),
        }
    }

    fn want(&self, id: &str) -> bool {
        self.selected.as_ref().is_none_or(|s| s.contains(id))
    }

    fn need_radios(&self) -> bool {
        self.airtime_not_self || self.radio_tx_retry
    }

    fn need_clients(&self) -> bool {
        self.client_rate || self.client_tx_retry || self.roaming_alt_ap
    }

    fn need_devices(&self) -> bool {
        self.port_renegotiated
            || self.device_reboot
            || self.port_errors_flaps
            || self.mesh_backhaul
            || self.device_temp
    }

    /// Exact set of response surface names historical snapshots need for the
    /// selected rules, guaranteed to stay a subset of
    /// [`crate::registry::Endpoint::in_check_history`].
    pub fn needed_surfaces(&self) -> std::collections::BTreeSet<&'static str> {
        let mut s = std::collections::BTreeSet::new();
        if self.ap_retry_share {
            s.insert("report_hourly_ap");
            s.insert("stat_device");
        }
        if self.client_signal {
            s.insert("report_hourly_user");
            s.insert("stat_sta");
        }
        if self.need_radios() || self.need_devices() || self.cpu_baseline || self.vap_anomalies {
            s.insert("stat_device");
        }
        if self.need_clients() {
            s.insert("stat_sta");
        }
        if self.wan_health {
            s.insert("stat_health");
        }
        for &name in &s {
            debug_assert!(
                crate::registry::Endpoint::is_check_history_surface(name),
                "longitudinal check surface {name} missing from Endpoint::in_check_history"
            );
        }
        s
    }

    /// Extract one snapshot's compact longitudinal inputs on a worker thread so
    /// the parsed `Snapshot` JSON tree can be dropped immediately.
    pub fn extract_snapshot(&self, input: &crate::series::SeriesInput<'_>) -> CheckSnapshotExtract {
        let empty_ok_with_active = |endpoint: &str, active_surface: &str| -> bool {
            let empty_ok = input.fetches.iter().any(|f| {
                f.endpoint == endpoint
                    && matches!(
                        f.outcome,
                        crate::log::FetchOutcome::Ok { rows: Some(0), .. }
                    )
            });
            empty_ok
                && input.responses.get(active_surface).is_some_and(|v| {
                    v.get("data")
                        .and_then(Value::as_array)
                        .or_else(|| v.as_array())
                        .is_some_and(|rows| !rows.is_empty())
                })
        };

        let clocked = input.collected_at_ms.is_some();
        let stat_sta_shape = if self.roaming_alt_ap && clocked {
            match input.responses.get(crate::series::AP_SIGNAL_SPEC.surface) {
                None if input.fetches.iter().any(|fetch| {
                    fetch.endpoint == crate::series::AP_SIGNAL_SPEC.surface
                        && matches!(fetch.outcome, crate::log::FetchOutcome::Failed { .. })
                }) =>
                {
                    StatStaShape::Failed
                }
                None => StatStaShape::Absent,
                Some(body) => match body.get("data").and_then(Value::as_array) {
                    None => StatStaShape::Malformed,
                    Some(rows) if rows.is_empty() => StatStaShape::Empty,
                    Some(_) => StatStaShape::UnidentifiedOrRows,
                },
            }
        } else {
            StatStaShape::Absent
        };

        CheckSnapshotExtract {
            stamp: input.stamp.to_string(),
            collected_at_ms: input.collected_at_ms,
            retry_rows: self
                .ap_retry_share
                .then(|| crate::series::extract_metric_rows(input, &crate::series::RETRY_SPEC)),
            signal_rows: self
                .client_signal
                .then(|| crate::series::extract_metric_rows(input, &crate::series::SIGNAL_SPEC)),
            rate_rows: self
                .client_rate
                .then(|| crate::series::extract_metric_rows(input, &crate::series::RATE_SPEC)),
            ap_signal_rows: (self.roaming_alt_ap && clocked)
                .then(|| crate::series::extract_metric_rows(input, &crate::series::AP_SIGNAL_SPEC)),
            cpu_rows: (self.cpu_baseline && clocked)
                .then(|| crate::series::extract_metric_rows(input, &crate::series::CPU_SPEC)),
            radios: (self.need_radios() && clocked)
                .then(|| radios(input.responses))
                .flatten(),
            clients: (self.need_clients() && clocked)
                .then(|| clients(input.responses))
                .flatten(),
            devices: (self.need_devices() && clocked)
                .then(|| devices(input.responses))
                .flatten(),
            vaps: (self.vap_anomalies && clocked)
                .then(|| vaps(input.responses))
                .flatten(),
            health: (self.wan_health && clocked)
                .then(|| health(input.responses))
                .flatten(),
            empty_hourly_ap_with_active_devices: self.ap_retry_share
                && empty_ok_with_active("report_hourly_ap", "stat_device"),
            empty_hourly_user_with_active_clients: self.client_signal
                && empty_ok_with_active("report_hourly_user", "stat_sta"),
            stat_sta_shape,
        }
    }
}

#[derive(Clone, Copy)]
enum StatStaShape {
    Failed,
    Absent,
    Malformed,
    Empty,
    UnidentifiedOrRows,
}

/// Compact per-snapshot longitudinal extract produced on worker threads and
/// folded immediately by [`CheckAccumulator::push`].
pub struct CheckSnapshotExtract {
    stamp: String,
    collected_at_ms: Option<u64>,
    retry_rows: Option<crate::series::SnapshotMetricRows>,
    signal_rows: Option<crate::series::SnapshotMetricRows>,
    rate_rows: Option<crate::series::SnapshotMetricRows>,
    ap_signal_rows: Option<crate::series::SnapshotMetricRows>,
    cpu_rows: Option<crate::series::SnapshotMetricRows>,
    radios: Option<Vec<Radio>>,
    clients: Option<Vec<ClientRf>>,
    devices: Option<Vec<DeviceHealth>>,
    vaps: Option<Vec<VapTelemetry>>,
    health: Option<HealthSummary>,
    empty_hourly_ap_with_active_devices: bool,
    empty_hourly_user_with_active_clients: bool,
    stat_sta_shape: StatStaShape,
}

#[derive(Default)]
struct WiredTracker {
    seen_wired: std::collections::BTreeSet<String>,
    not_exclusively_wired: std::collections::BTreeSet<String>,
    mac_to_id: std::collections::HashMap<String, u32>,
    /// Clocked collection instants and the interned normalized client MACs
    /// observed at each instant (used by `RULE_CLIENT_RATE` to count distinct
    /// wireless instants after `wired_only` is finalized).
    rate_instants: std::collections::BTreeMap<u64, Vec<u32>>,
}

impl WiredTracker {
    fn intern(&mut self, mac: String) -> u32 {
        if let Some(&id) = self.mac_to_id.get(&mac) {
            return id;
        }
        let id = u32::try_from(self.mac_to_id.len()).expect("client count fits u32");
        self.mac_to_id.insert(mac, id);
        id
    }

    fn push(&mut self, ts_ms: u64, rows: &[ClientRf], track_rate_instants: bool) {
        let mut ts_macs: Option<Vec<u32>> = track_rate_instants.then(Vec::new);
        for client in rows {
            let Some(mac) = client
                .mac
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            if client.is_wired == Some(true) {
                self.seen_wired.insert(mac.to_string());
            } else {
                self.not_exclusively_wired.insert(mac.to_string());
            }
            if let Some(list) = ts_macs.as_mut() {
                let id = self.intern(normalize_mac_key(mac));
                list.push(id);
            }
        }
        if let Some(mut list) = ts_macs
            && !list.is_empty()
        {
            list.sort_unstable();
            list.dedup();
            self.rate_instants.entry(ts_ms).or_default().extend(list);
        }
    }

    fn finish(self) -> (std::collections::BTreeSet<String>, usize) {
        let wired_only: std::collections::BTreeSet<String> = self
            .seen_wired
            .difference(&self.not_exclusively_wired)
            .cloned()
            .collect();
        let wired_ids: std::collections::HashSet<u32> = wired_only
            .iter()
            .filter_map(|mac| self.mac_to_id.get(&normalize_mac_key(mac)).copied())
            .collect();
        let mut wireless_instants = 0usize;
        for macs in self.rate_instants.values() {
            if macs.iter().any(|id| !wired_ids.contains(id)) {
                wireless_instants += 1;
                if wireless_instants >= 8 {
                    break;
                }
            }
        }
        (wired_only, wireless_instants)
    }
}

/// Streaming single-pass accumulator for all 15 longitudinal snapshot `check`
/// rules. Retains compact per-rule observations only; never holds parsed
/// historical `Snapshot` JSON trees.
pub struct CheckAccumulator {
    plan: CheckPlan,
    stamps: Vec<String>,
    any_clocked: bool,
    clocked_count: usize,
    recent_empty_hourly_ap: usize,
    recent_empty_hourly_user: usize,
    roaming_counts: RoamingStaSurfaceCounts,
    wired: WiredTracker,
    ap_retry: Option<crate::series::SeriesAccumulator<'static>>,
    client_signal: Option<crate::series::SeriesAccumulator<'static>>,
    client_rate: Option<crate::series::SeriesAccumulator<'static>>,
    roaming_ap_signal: Option<crate::series::SeriesAccumulator<'static>>,
    cpu: Option<crate::series::SeriesAccumulator<'static>>,
    airtime_not_self: AirtimeNotSelfAcc,
    radio_tx_retry: RadioTxRetryAcc,
    client_tx_retry: ClientTxRetryAcc,
    port_speed: PortSpeedAcc,
    device_reboot: DeviceRebootAcc,
    vap_anomalies: VapAnomaliesAcc,
    port_errors: PortErrorsAcc,
    mesh_backhaul: MeshBackhaulAcc,
    device_temp: DeviceTempAcc,
    wan_health: WanHealthAcc,
}

impl CheckAccumulator {
    pub fn new(plan: CheckPlan) -> Self {
        let ap_retry = plan
            .ap_retry_share
            .then(|| crate::series::SeriesAccumulator::new(&crate::series::RETRY_SPEC));
        let client_signal = plan
            .client_signal
            .then(|| crate::series::SeriesAccumulator::new(&crate::series::SIGNAL_SPEC));
        let client_rate = plan
            .client_rate
            .then(|| crate::series::SeriesAccumulator::new(&crate::series::RATE_SPEC));
        let roaming_ap_signal = plan
            .roaming_alt_ap
            .then(|| crate::series::SeriesAccumulator::new(&crate::series::AP_SIGNAL_SPEC));
        let cpu = plan
            .cpu_baseline
            .then(|| crate::series::SeriesAccumulator::new(&crate::series::CPU_SPEC));
        CheckAccumulator {
            plan,
            stamps: Vec::new(),
            any_clocked: false,
            clocked_count: 0,
            recent_empty_hourly_ap: 0,
            recent_empty_hourly_user: 0,
            roaming_counts: RoamingStaSurfaceCounts::default(),
            wired: WiredTracker::default(),
            ap_retry,
            client_signal,
            client_rate,
            roaming_ap_signal,
            cpu,
            airtime_not_self: AirtimeNotSelfAcc::default(),
            radio_tx_retry: RadioTxRetryAcc::default(),
            client_tx_retry: ClientTxRetryAcc::default(),
            port_speed: PortSpeedAcc::default(),
            device_reboot: DeviceRebootAcc::default(),
            vap_anomalies: VapAnomaliesAcc::default(),
            port_errors: PortErrorsAcc::default(),
            mesh_backhaul: MeshBackhaulAcc::default(),
            device_temp: DeviceTempAcc::default(),
            wan_health: WanHealthAcc::default(),
        }
    }

    pub fn push(&mut self, extract: CheckSnapshotExtract) {
        let stamp_id = u32::try_from(self.stamps.len()).expect("snapshot count fits u32");
        self.stamps.push(extract.stamp);

        if extract.empty_hourly_ap_with_active_devices {
            self.recent_empty_hourly_ap += 1;
        } else {
            self.recent_empty_hourly_ap = 0;
        }
        if extract.empty_hourly_user_with_active_clients {
            self.recent_empty_hourly_user += 1;
        } else {
            self.recent_empty_hourly_user = 0;
        }

        if let (Some(acc), Some(rows)) = (self.ap_retry.as_mut(), extract.retry_rows) {
            acc.push_extracted(rows);
        }
        if let (Some(acc), Some(rows)) = (self.client_signal.as_mut(), extract.signal_rows) {
            acc.push_extracted(rows);
        }
        if let (Some(acc), Some(rows)) = (self.client_rate.as_mut(), extract.rate_rows) {
            acc.push_extracted(rows);
        }

        let Some(ts_ms) = extract.collected_at_ms else {
            self.roaming_counts.clockless += 1;
            return;
        };
        self.any_clocked = true;
        self.clocked_count += 1;
        self.roaming_counts.clocked += 1;
        if self.plan.roaming_alt_ap {
            match extract.stat_sta_shape {
                StatStaShape::Failed => self.roaming_counts.failed += 1,
                StatStaShape::Absent => self.roaming_counts.absent += 1,
                StatStaShape::Malformed => self.roaming_counts.malformed += 1,
                StatStaShape::Empty => self.roaming_counts.empty += 1,
                StatStaShape::UnidentifiedOrRows => self.roaming_counts.unidentified += 1,
            }
        }

        if let (Some(acc), Some(rows)) = (self.roaming_ap_signal.as_mut(), extract.ap_signal_rows) {
            acc.push_extracted(rows);
        }
        if let (Some(acc), Some(rows)) = (self.cpu.as_mut(), extract.cpu_rows) {
            acc.push_extracted(rows);
        }

        if let Some(ref snap_radios) = extract.radios {
            if self.plan.airtime_not_self {
                self.airtime_not_self.push(ts_ms, stamp_id, snap_radios);
            }
            if self.plan.radio_tx_retry {
                self.radio_tx_retry.push(ts_ms, stamp_id, snap_radios);
            }
        }
        if let Some(ref snap_clients) = extract.clients {
            self.wired.push(ts_ms, snap_clients, self.plan.client_rate);
        }
        if self.plan.client_tx_retry {
            self.client_tx_retry.push(ts_ms, extract.clients.as_deref());
        }
        if let Some(ref snap_devs) = extract.devices {
            if self.plan.port_renegotiated {
                self.port_speed.push(ts_ms, stamp_id, snap_devs);
            }
            if self.plan.device_reboot {
                self.device_reboot.push(ts_ms, stamp_id, snap_devs);
            }
            if self.plan.port_errors_flaps {
                self.port_errors.push(ts_ms, stamp_id, snap_devs);
            }
            if self.plan.mesh_backhaul {
                self.mesh_backhaul.push(ts_ms, stamp_id, snap_devs);
            }
            if self.plan.device_temp {
                self.device_temp.push(ts_ms, stamp_id, snap_devs);
            }
        }
        if self.plan.vap_anomalies
            && let Some(snap_vaps) = extract.vaps
        {
            self.vap_anomalies.push(ts_ms, stamp_id, snap_vaps);
        }
        if self.plan.wan_health
            && let Some(summary) = extract.health
        {
            self.wan_health.push(ts_ms, summary);
        }
    }

    /// Evaluate all selected predicate rules (over the full newest snapshot)
    /// and all selected longitudinal rules (over the streamed accumulators).
    pub fn finish(
        self,
        newest_stamp: &str,
        responses: &Map<String, Value>,
        collected_at_ms: Option<u64>,
        ruleset: &crate::ruleset::Ruleset,
    ) -> CheckReport {
        let mut report = CheckReport {
            schema: CHECK_SCHEMA,
            ..Default::default()
        };
        let plan = &self.plan;
        let want = |id: &str| plan.want(id);
        let newest_stamp_id = self
            .stamps
            .len()
            .checked_sub(1)
            .map(|i| u32::try_from(i).expect("stamp id fits u32"));
        let any_clocked = collected_at_ms.is_some() || self.any_clocked;

        const RADIO_RULES: [&str; 8] = [
            RULE_CHANNEL_AUTO,
            RULE_CHANNEL_NOT_IN_EFFECT,
            RULE_WIDTH_NOT_IN_EFFECT,
            RULE_MIN_RSSI_ACTIVE,
            RULE_BAND_2G_OVERLAP_RISK,
            RULE_TX_POWER_AUTO_OR_MAX,
            RULE_TX_POWER_BAND_IMBALANCE,
            RULE_OWN_SITE_CHANNEL_OVERLAP,
        ];
        let any_radio_rule = RADIO_RULES.iter().any(|&r| want(r));
        let want_neighbor_cci = want(RULE_NEIGHBOR_CCI_STRONG);

        let decoded = if any_radio_rule || want_neighbor_cci {
            radios(responses)
        } else {
            None
        };

        if any_radio_rule {
            match &decoded {
                Some(radios) => {
                    if want(RULE_CHANNEL_AUTO) {
                        rule_channel_auto(radios, &mut report);
                    }
                    if want(RULE_CHANNEL_NOT_IN_EFFECT) {
                        rule_channel_not_in_effect(radios, &mut report);
                    }
                    if want(RULE_WIDTH_NOT_IN_EFFECT) {
                        rule_width_not_in_effect(radios, &mut report);
                    }
                    if want(RULE_MIN_RSSI_ACTIVE) {
                        rule_min_rssi_active(radios, &mut report);
                    }
                    if want(RULE_BAND_2G_OVERLAP_RISK) {
                        rule_band_2g_overlap_risk(radios, &mut report);
                    }
                    if want(RULE_TX_POWER_AUTO_OR_MAX) {
                        rule_tx_power_auto_or_max(radios, &mut report);
                    }
                    if want(RULE_TX_POWER_BAND_IMBALANCE) {
                        rule_tx_power_band_imbalance(radios, ruleset, &mut report);
                    }
                    if want(RULE_OWN_SITE_CHANNEL_OVERLAP) {
                        rule_own_site_channel_overlap(responses, radios, ruleset, &mut report);
                    }
                }
                None => {
                    for rule in RADIO_RULES {
                        if want(rule) {
                            report.indeterminate.push(Indeterminate {
                                rule,
                                subject: None,
                                reason: "stat/device absent from this snapshot — see its reachability matrix"
                                    .to_string(),
                            });
                        }
                    }
                }
            }
        }
        if want_neighbor_cci {
            rule_neighbor_cci_strong(
                responses,
                decoded.as_deref(),
                collected_at_ms,
                ruleset,
                &mut report,
            );
        }

        if want(RULE_OPTIMIZER_STATE) {
            match optimizer(responses) {
                Some(policy) => {
                    rule_optimizer_state(&policy, &mut report);
                }
                None => {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_OPTIMIZER_STATE,
                        subject: None,
                        reason: "radio_ai absent from get/setting in this snapshot (projection, fetch \
                                 failure, or this controller does not ship it) — the optimizer's state \
                                 is unknowable, which is NOT the same as off"
                            .to_string(),
                    });
                }
            }
        }

        if want(RULE_WLAN_ROAMING_ASSISTANT) {
            rule_wlan_roaming_assistant_active(responses, &mut report);
        }
        if want(RULE_WLAN_PROTOCOL_HYGIENE) {
            rule_wlan_protocol_hygiene(responses, &mut report);
        }
        if want(RULE_CLASSIFICATION_COVERAGE) {
            rule_classification_coverage(responses, ruleset, &mut report);
        }

        let (wired_only, clocked_wireless_instants) = self.wired.finish();

        if let Some(ref acc) = self.ap_retry {
            rule_ap_retry_share_from_acc(
                responses,
                ruleset,
                any_clocked,
                self.recent_empty_hourly_ap,
                acc,
                &mut report,
            );
        }
        if plan.radio_tx_retry {
            self.radio_tx_retry
                .finish(&self.stamps, ruleset, &mut report);
        }
        if plan.airtime_not_self {
            self.airtime_not_self
                .finish(&self.stamps, ruleset, &mut report);
        }
        if let Some(ref acc) = self.client_signal {
            rule_client_signal_from_acc(
                responses,
                ruleset,
                any_clocked,
                self.recent_empty_hourly_user,
                acc,
                &mut report,
            );
        }
        if let Some(ref acc) = self.client_rate {
            rule_client_rate_from_acc(
                responses,
                ruleset,
                acc,
                &wired_only,
                self.any_clocked,
                clocked_wireless_instants,
                &mut report,
            );
        }
        if plan.client_tx_retry {
            self.client_tx_retry
                .finish(responses, ruleset, &wired_only, &mut report);
        }
        if let Some(ref acc) = self.roaming_ap_signal {
            rule_roaming_alternate_ap_from_acc(
                responses,
                ruleset,
                acc,
                &wired_only,
                self.roaming_counts,
                &mut report,
            );
        }
        if want(RULE_UPLINK_SPEED) {
            rule_uplink_speed_below_max(responses, &mut report);
        }
        if plan.port_renegotiated {
            self.port_speed.finish(&self.stamps, responses, &mut report);
        }
        if let Some(ref acc) = self.cpu {
            rule_cpu_elevated_from_acc(responses, ruleset, self.clocked_count, acc, &mut report);
        }
        if plan.device_reboot {
            self.device_reboot
                .finish(&self.stamps, responses, &mut report);
        }
        if plan.vap_anomalies {
            self.vap_anomalies.finish(&self.stamps, &mut report);
        }
        if want(RULE_FIRMWARE_SKEW) {
            rule_firmware_skew(responses, &mut report);
        }
        if plan.port_errors_flaps {
            let newest_resp = newest_stamp_id.map(|_| responses);
            self.port_errors
                .finish(&self.stamps, newest_resp, &mut report);
        }
        if want(RULE_POE_BUDGET) {
            rule_poe_budget_high(responses, &mut report);
        }
        if plan.mesh_backhaul {
            let newest = newest_stamp_id.map(|id| (id, responses));
            self.mesh_backhaul
                .finish(&self.stamps, newest, ruleset, &mut report);
        }
        if plan.device_temp {
            let newest = newest_stamp_id.map(|id| (id, responses));
            self.device_temp
                .finish(&self.stamps, newest, ruleset, &mut report);
        }
        if plan.wan_health {
            let newest = newest_stamp_id.map(|_| (newest_stamp, responses));
            self.wan_health.finish(newest, ruleset, &mut report);
        }

        report
    }
}

fn radio_subject(radio: &Radio) -> Subject {
    let (name, band) = radio
        .config
        .as_ref()
        .map(|c| (c.name.clone(), c.band.clone()))
        .or_else(|| {
            radio
                .stats
                .as_ref()
                .map(|s| (s.name.clone(), s.band.clone()))
        })
        .unwrap_or((None, None));
    Subject::Radio {
        device_mac: radio.device.mac.clone(),
        device_name: radio.device.name.clone(),
        radio: name,
        band,
    }
}

/// Vendor-indexed evidence name (I18a): `radio_table[wifi1].channel` when the
/// radio name is known, the bare family spelling when it is not.
fn indexed(table: &str, radio_name: Option<&str>, field: &str) -> String {
    match radio_name {
        Some(name) => format!("{table}[{name}].{field}"),
        None => format!("{table}[].{field}"),
    }
}

// ---------------------------------------------------------------------------
// The controller optimizer's own configuration.
// ---------------------------------------------------------------------------

const RULE_AP_RETRY_SHARE: &str = "capacity.ap_retry_share";

fn non_blank_subjects(subjects: Vec<&str>) -> Vec<&str> {
    subjects
        .into_iter()
        .filter(|id| !id.trim().is_empty())
        .collect()
}

fn format_spacing_secs(w: u64) -> String {
    if w < 60 {
        format!("{w}-second")
    } else if w.is_multiple_of(60) {
        format!("{}-minute", w / 60)
    } else {
        format!("{}m{}s", w / 60, w % 60)
    }
}

/// Corpus provenance for a measurement finding. Needs no new field on `Finding`
/// because every `Point` already names the snapshot that supplied it, so the
/// distinct set of those IS the corpus (I27). Branches on `SourceKind` so
/// instantaneous samples are never mislabeled as settled buckets (I4).
fn corpus_line(m: &crate::series::Measured, source: crate::series::SourceKind) -> String {
    match source {
        crate::series::SourceKind::VendorBucketed => {
            let window = match m.window_secs {
                Some(w) => format!(
                    "{} buckets, width DERIVED from observed spacing",
                    format_spacing_secs(w)
                ),
                None => "bucket width not claimable from the observed spacing".to_string(),
            };
            format!(
                "{} settled value(s) from {} snapshot(s); {window}",
                m.n,
                m.corpus.len()
            )
        }
        crate::series::SourceKind::SnapshotSampled => {
            let cadence = match m.window_secs {
                Some(w) => format!(
                    "{} sampling cadence (instantaneous samples; no interval covered)",
                    format_spacing_secs(w)
                ),
                None => "sampling cadence not uniform (instantaneous samples; no interval covered)"
                    .to_string(),
            };
            format!(
                "{} sample(s) from {} snapshot(s); {cadence}",
                m.n,
                m.corpus.len()
            )
        }
    }
}

/// Why a series could not be reduced, in the rule's own vocabulary. Each variant
/// is a different remedy, which is why `NotMeasurable` is not one string.
fn not_measurable_reason(
    why: &crate::series::NotMeasurable,
    surface: &str,
    quantity: &str,
    series: &crate::series::Series,
) -> String {
    let is_sampled = matches!(series.source, crate::series::SourceKind::SnapshotSampled);
    let unit_plural = if is_sampled { "samples" } else { "buckets" };
    let unit_singular = if is_sampled { "sample(s)" } else { "bucket(s)" };
    let settled_plural = if is_sampled {
        "usable samples"
    } else {
        "settled buckets"
    };
    match why {
        crate::series::NotMeasurable::NoPoints => format!(
            "{surface} carried no {unit_plural} for this subject — absent, which is not the same \
             fact as the endpoint returning nothing and not the same as a quiet interval"
        ),
        crate::series::NotMeasurable::NoValues { points } => {
            // The series already accounted for WHICH term was missing, by name.
            // Quote it rather than re-deriving a vaguer version here: "a term the
            // metric needs was absent" loses the field name, which is the entire
            // actionable content (I15).
            let accounting: Vec<&str> = series
                .notes
                .iter()
                .filter(|n| n.contains("carried") || n.contains("row-sighting"))
                .map(String::as_str)
                .collect();
            let detail = if accounting.is_empty() {
                "no per-term accounting was produced, which is itself unexpected".to_string()
            } else {
                accounting.join("; ")
            };
            format!(
                "{points} {unit_singular} exist but none yielded a {quantity} — nothing was \
                 measured, which is not the same as nothing being wrong. {detail}"
            )
        }
        crate::series::NotMeasurable::TooFew { have, need } => format!(
            "too few {settled_plural}: {have} with a usable {quantity}, and \"sustained\" needs \
             at least {need}. A shorter run cannot tell a persistent condition from a brief one"
        ),
    }
}
const RULE_CLIENT_SIGNAL: &str = "coverage.client_signal_sustained";
const RULE_CLIENT_RATE: &str = "throughput.client_rate_concentrated_low";
const RULE_ROAMING_ALTERNATE_AP: &str = "roaming.client_alternate_ap_observed";
const RULE_UPLINK_SPEED: &str = "ap_health.uplink_speed_below_max";
const RULE_PORT_RENEGOTIATED: &str = "ap_health.port_speed_renegotiated";
const RULE_CPU_BASELINE: &str = "ap_health.cpu_elevated_above_baseline";
const RULE_DEVICE_REBOOT: &str = "ap_health.device_reboot_observed";
const RULE_VAP_ANOMALIES: &str = "ap_health.vap_anomalies_persistent";

fn normalize_mac_key(mac: &str) -> String {
    crate::types::Mac::parse(mac.trim())
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|_| mac.trim().to_string())
}

/// A client's subject, named from `stat_sta` when the snapshot carries it. A
/// client that has left since the buckets were recorded has no name here, which
/// is a different fact from being unnamed — 24 of 29 unnamed subjects on this
/// deployment were present and simply carry no `name`/`hostname`.
fn client_subject(mac: &str, responses: &Map<String, Value>) -> Subject {
    let key = crate::types::Mac::parse(mac.trim())
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|_| mac.trim().to_string());
    let name = crate::fields::client_display_names(responses).remove(&key);
    Subject::Client {
        mac: mac.to_string(),
        name,
    }
}
/// An AP's subject, named from `stat_device` when the snapshot carries it, so a
/// finding about a device reads like every other finding about that device.
fn subject_for(ap: &str, responses: &Map<String, Value>) -> Subject {
    let key = crate::types::Mac::parse(ap.trim())
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|_| ap.trim().to_string());
    let name = crate::fields::device_display_names(responses).remove(&key);
    Subject::Device {
        mac: ap.to_string(),
        name,
    }
}

fn format_ap_label(mac: &str, device_names: &std::collections::BTreeMap<String, String>) -> String {
    match device_names.get(mac) {
        Some(name) if !name.trim().is_empty() => format!("{name} ({mac})"),
        _ => mac.to_string(),
    }
}

fn exact_median(values: &[f64]) -> f64 {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    if sorted.len().is_multiple_of(2) {
        let mid = sorted.len() / 2;
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[sorted.len() / 2]
    }
}

/// Which entries of a timestamp-sorted list share their timestamp with a
/// neighbour.
///
/// The event feed gives each event a millisecond timestamp and an opaque id;
/// nothing in the captured corpus orders events within a millisecond
/// (Measured: the fields are `id`, `key`, `timestamp`, `parameters`, `target`
/// and `message_raw`). Two events with one timestamp therefore have no known
/// order, and sorting them by id would invent one. A rule that reasons about
/// one event being "immediately followed by" another leaves tied events out
/// and says so.
pub(super) struct TimestampTies {
    tied: Vec<bool>,
    groups: usize,
}

impl TimestampTies {
    pub(super) fn of(sorted_ts: &[u64]) -> Self {
        let mut tied = vec![false; sorted_ts.len()];
        let mut groups = 0;
        for i in 1..sorted_ts.len() {
            if sorted_ts[i] == sorted_ts[i - 1] {
                if !tied[i - 1] {
                    groups += 1;
                }
                tied[i - 1] = true;
                tied[i] = true;
            }
        }
        Self { tied, groups }
    }

    /// True when entries `i` and `i + 1` exist and are in a known order.
    pub(super) fn ordered(&self, i: usize) -> bool {
        matches!(self.tied.get(i..i + 2), Some([false, false]))
    }

    /// How many entries have no known position.
    pub(super) fn events(&self) -> usize {
        self.tied.iter().filter(|tied| **tied).count()
    }

    /// Upper bound on the adjacent pairs left out: a group of `k` tied
    /// entries hides `k - 1` pairs inside it and one on each side.
    pub(super) fn uncounted_pairs(&self) -> usize {
        self.events() + self.groups
    }
}

/// Deduplicate and conflict-check observations bucketed by `collected_at_ms`.
///
/// Matches `series.rs`'s unorderable-tie discipline:
/// - When every observation at timestamp `t` agrees (`v == first`), keep ONE
///   `(t, first)` sample so duplicate artifacts sharing `collected_at_ms`
///   cannot inflate sample counts.
/// - When observations at timestamp `t` disagree, drop timestamp `t` entirely
///   and increment `unorderable_conflicts`.
///
/// Inline co-temporal fold for one timestamp: avoids allocating a `Vec<T>` per
/// `(subject, ts_ms)` while preserving exact `resolve_cotemporal` semantics
/// (keep `first` iff every observation at `ts_ms` equals `first`; else drop).
pub(super) enum Cotemporal<T> {
    One(T),
    Conflict,
}

impl<T: PartialEq> Cotemporal<T> {
    pub(super) fn push(map: &mut std::collections::BTreeMap<u64, Self>, ts_ms: u64, value: T) {
        match map.entry(ts_ms) {
            std::collections::btree_map::Entry::Vacant(v) => {
                v.insert(Cotemporal::One(value));
            }
            std::collections::btree_map::Entry::Occupied(mut o) => {
                o.get_mut().merge(value);
            }
        }
    }

    pub(super) fn merge(&mut self, value: T) {
        if let Cotemporal::One(first) = self
            && *first != value
        {
            *self = Cotemporal::Conflict;
        }
    }
}

fn resolve_cotemporal<T>(
    map: std::collections::BTreeMap<u64, Cotemporal<T>>,
) -> (Vec<(u64, T)>, usize) {
    let mut resolved = Vec::with_capacity(map.len());
    let mut unorderable_conflicts = 0usize;
    for (ts, slot) in map {
        match slot {
            Cotemporal::One(first) => resolved.push((ts, first)),
            Cotemporal::Conflict => unorderable_conflicts += 1,
        }
    }
    (resolved, unorderable_conflicts)
}

// ---------------------------------------------------------------------------
// Rendering: human text follows the same finding shape as the README's
// console sketches (severity/rule/subject, evidence lines, falsifier);
// --json is the stable machine contract (versioned by CHECK_SCHEMA).
// ---------------------------------------------------------------------------

/// Findings at warn-or-above that the operator has NOT accepted. This is the
/// exit-code population: `accepted` subtracts from the nag, never from the
/// record.
pub fn actionable(report: &CheckReport) -> usize {
    report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warn && !f.accepted)
        .count()
}

/// Corroborate `governance.channel_not_in_effect` findings with recent radar
/// events from the site-wide event feed (`events/all.jsonl`).
///
/// Pure over its inputs. Appends the newest matching radar event within 24h
/// ending at `newest_ms` as additional evidence — NEVER changes severity,
/// confidence, or competing explanations (event testimony is not causal proof).
pub fn corroborate_radar_events(
    report: &mut CheckReport,
    events: &[crate::events::StreamLine],
    newest_ms: Option<u64>,
) {
    const RADAR_WINDOW_MS: u64 = 24 * 3_600_000;
    let Some(now_ms) = newest_ms else {
        return;
    };

    fn radar_id_matches(candidate: &str, device_mac: &str, device_name: Option<&str>) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let mac_match = match (
            crate::types::Mac::parse(candidate),
            crate::types::Mac::parse(device_mac),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => candidate == device_mac,
        };
        if mac_match {
            return true;
        }
        device_name.is_some_and(|name| !name.is_empty() && candidate == name)
    }

    fn record_device_ids(record: &Value) -> [Option<&str>; 5] {
        let params = record.get("parameters");
        let dev = params.and_then(|p| p.get("DEVICE"));
        let ap = params.and_then(|p| p.get("AP"));
        [
            dev.and_then(|d| d.get("id")).and_then(Value::as_str),
            dev.and_then(|d| d.get("name")).and_then(Value::as_str),
            ap.and_then(|a| a.get("id")).and_then(Value::as_str),
            ap.and_then(|a| a.get("name")).and_then(Value::as_str),
            record.get("ap").and_then(Value::as_str),
        ]
    }

    for finding in &mut report.findings {
        if finding.rule != RULE_CHANNEL_NOT_IN_EFFECT {
            continue;
        }
        let Subject::Radio {
            device_mac,
            device_name,
            ..
        } = &finding.subject
        else {
            continue;
        };

        let newest_match = events
            .iter()
            .filter_map(|line| {
                let crate::events::StreamLine::Event {
                    id, ts_ms, record, ..
                } = line
                else {
                    return None;
                };
                if *ts_ms > now_ms || now_ms.saturating_sub(*ts_ms) > RADAR_WINDOW_MS {
                    return None;
                }
                let key = record.get("key").and_then(Value::as_str)?;
                if !key.to_ascii_uppercase().contains("RADAR") {
                    return None;
                }
                let matches_device = record_device_ids(record)
                    .into_iter()
                    .flatten()
                    .any(|cand| radar_id_matches(cand, device_mac, device_name.as_deref()));
                matches_device.then_some((*ts_ms, id.as_str(), key))
            })
            .max_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));

        if let Some((ts_ms, id, key)) = newest_match {
            finding.add_evidence(Evidence::at(
                "radar event corroboration",
                format!(
                    "{key} ({id}) at {} — consistent with DFS vacate (event testimony, not causal proof)",
                    crate::quiet::fmt_utc_ms(ts_ms)
                ),
                "events/all",
            ));
        }
    }
}

/// Apply the operator's `[[context]]` rules to a finished report. Separate pass
/// for the same reason as the diff's: what is true and what it means to this
/// operator are different questions, and the second must not reach into the
/// first.
pub fn apply_context(report: &mut CheckReport, ruleset: &crate::ruleset::Ruleset) {
    for f in report.findings.iter_mut() {
        let keys = crate::quiet::finding_context_keys(f);
        if let Some(note) = crate::quiet::context_for_finding(&keys, f.rule, ruleset) {
            f.context = note.text;
            f.accepted = note.accepted;
        }
    }
}

pub fn render_human(report: &CheckReport) -> String {
    render_human_filtered(report, None)
}

/// Render human output while optionally hiding findings below `min_severity`.
///
/// Duplicate display-name disambiguation is always computed over the FULL
/// unfiltered `report.findings` so hiding `Info` rows under `--severity warn`
/// never strips MAC disambiguators from an ambiguous AP name.
pub fn render_human_filtered(report: &CheckReport, min_severity: Option<Severity>) -> String {
    let mut out = String::new();
    let warn_plus = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::Warn)
        .count();
    let accepted = report.findings.iter().filter(|f| f.accepted).count();
    let accepted_note = if accepted > 0 {
        format!("  ·  {accepted} accepted by you")
    } else {
        String::new()
    };
    out.push_str(&format!(
        "{} finding(s)  ·  {} indeterminate  ·  {} at warn or above{accepted_note}\n",
        report.findings.len(),
        report.indeterminate.len(),
        warn_plus
    ));
    if let Some(min_sev) = min_severity {
        let hidden = report
            .findings
            .iter()
            .filter(|f| f.severity < min_sev)
            .count();
        if min_sev == Severity::Warn {
            out.push_str(&format!(
                "({hidden} info finding(s) hidden by --severity warn)\n"
            ));
        }
    }
    out.push('\n');
    // Order human output by descending severity (`CRIT` -> `WARN` -> `INFO`)
    // via stable sort so the findings driving exit code 1 always surface at
    // the top while preserving deterministic rule/entity order within each tier.
    let mut ordered: Vec<&Finding> = report.findings.iter().collect();
    ordered.sort_by(|a, b| b.severity.cmp(&a.severity));

    // One note per subject, same reason as the diff's: an annotation repeated
    // under every finding about one device is wallpaper.
    let mut context_shown: Vec<(String, String)> = Vec::new();
    for f in ordered {
        if let Some(min_sev) = min_severity
            && f.severity < min_sev
        {
            continue;
        }
        let sev = match f.severity {
            Severity::Info => "INFO",
            Severity::Warn => "WARN",
            Severity::Critical => "CRIT",
        };
        out.push_str(&format!(
            "{sev:5}  {:32} {}\n",
            f.rule,
            crate::quiet::sanitize_terminal(&subject_line_in(&f.subject, &report.findings))
        ));
        crate::quiet::push_hanging_wrapped(
            &mut out,
            "       ",
            "       ",
            &crate::quiet::sanitize_terminal(&f.summary),
            100,
        );
        for e in f.evidence() {
            out.push_str(&format!(
                "       evidence: {} = {}  ({})\n",
                crate::quiet::sanitize_terminal(&e.name),
                crate::quiet::sanitize_terminal(&e.value),
                crate::quiet::sanitize_terminal(&e.source)
            ));
        }
        crate::quiet::push_hanging_wrapped(
            &mut out,
            "       falsifier: ",
            "                  ",
            &crate::quiet::sanitize_terminal(&f.falsifier),
            100,
        );
        if let Some(ctx) = &f.context {
            let key = (subject_line(&f.subject), ctx.clone());
            if !context_shown.contains(&key) {
                crate::quiet::push_hanging_wrapped(
                    &mut out,
                    "       you noted: ",
                    "                  ",
                    &crate::quiet::sanitize_terminal(ctx),
                    100,
                );
                context_shown.push(key);
            }
        }
        if f.accepted {
            out.push_str("       accepted by you — reported, not counted\n");
        }
        out.push('\n');
    }
    for i in &report.indeterminate {
        // "-" for no-subject: distinct from any real subject rendering (the
        // JSON contract keeps them distinct too: null vs an object).
        let subject = i
            .subject
            .as_ref()
            .map(|s| crate::quiet::sanitize_terminal(&subject_line(s)))
            .unwrap_or_else(|| "-".to_string());
        out.push_str(&format!("INDET  {:32} {subject}\n", i.rule));
        crate::quiet::push_hanging_wrapped(
            &mut out,
            "       ",
            "       ",
            &crate::quiet::sanitize_terminal(&i.reason),
            100,
        );
        out.push('\n');
    }
    out
}

/// A subject's display line, disambiguated by MAC when the display name is not
/// unique among the findings being rendered.
///
/// Two access points can carry the same name, and findings about each would
/// then have byte-identical headers. Appending the MAC unconditionally would
/// be noise on the common case.
fn subject_line_in(subject: &Subject, all: &[Finding]) -> String {
    if let Subject::Radio {
        device_mac,
        device_name: Some(_),
        ..
    } = subject
    {
        let plain = subject_line(subject);
        let ambiguous = all.iter().any(|f| match &f.subject {
            Subject::Radio { device_mac: m, .. } => {
                m != device_mac && subject_line(&f.subject) == plain
            }
            _ => false,
        });
        if ambiguous {
            return format!("{plain} ({device_mac})");
        }
    }
    subject_line(subject)
}

fn subject_line(subject: &Subject) -> String {
    match subject {
        Subject::Site { scope } => format!("site:{scope}"),
        Subject::Device { mac, name } | Subject::Client { mac, name } => match name {
            Some(n) => format!("{n}:{mac}"),
            None => mac.clone(),
        },
        Subject::Radio {
            device_name,
            device_mac,
            band,
            ..
        } => format!(
            "{}:{}",
            device_name.clone().unwrap_or_else(|| device_mac.clone()),
            band.clone().unwrap_or_else(|| "?".to_string())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_ties_mark_every_entry_without_a_known_position() {
        // Index:                        0   1   2   3   4   5
        let ties = TimestampTies::of(&[10, 20, 30, 30, 40, 50]);
        assert_eq!(ties.events(), 2);
        // Left out: (20, 30a), (30a, 30b), (30b, 40).
        assert_eq!(ties.uncounted_pairs(), 3);
        assert_eq!(
            (0..6).map(|i| ties.ordered(i)).collect::<Vec<_>>(),
            [true, false, false, false, true, false],
            "only (10, 20) and (40, 50) are in a known order; index 5 has no successor"
        );

        // Two groups: {20, 20} hides 1 + 2 pairs, {40, 40, 40} hides 2 + 2.
        let two_groups = TimestampTies::of(&[10, 20, 20, 30, 40, 40, 40, 50]);
        assert_eq!((two_groups.events(), two_groups.uncounted_pairs()), (5, 7));
        assert!((0..8).all(|i| !two_groups.ordered(i)));

        let clean = TimestampTies::of(&[1, 2, 3]);
        assert_eq!((clean.events(), clean.uncounted_pairs()), (0, 0));
        assert_eq!(
            (0..3).map(|i| clean.ordered(i)).collect::<Vec<_>>(),
            [true, true, false]
        );
        let empty = TimestampTies::of(&[]);
        assert!(!empty.ordered(0));
    }

    #[test]
    fn severity_orders_for_exit_code_purposes() {
        assert!(Severity::Warn > Severity::Info);
        assert!(Severity::Critical > Severity::Warn);
    }

    #[test]
    fn render_human_sorts_severity_descending_and_keeps_left_gutter_clear_under_100_cols() {
        let mk = |rule: &'static str, sev: Severity| {
            Finding::new(
                rule,
                SleClass::Governance,
                sev,
                Confidence::High,
                Subject::Site {
                    scope: "site".to_string(),
                },
                "a deliberately verbose measurement summary explaining what was measured across \
                 the deployment and naming three candidate mechanisms that this single surface \
                 cannot distinguish on its own"
                    .to_string(),
                Evidence::at("k", "v", "stat_device"),
                vec![],
                "observe the exact metric return below threshold on the next settled bucket \
                 after applying a controlled single-variable change"
                    .to_string(),
            )
        };
        let report = CheckReport {
            schema: CHECK_SCHEMA,
            snapshot: None,
            corpus: None,
            findings: vec![
                mk("governance.info_first", Severity::Info),
                mk("governance.warn_first", Severity::Warn),
                mk("governance.crit_top", Severity::Critical),
                mk("governance.warn_second", Severity::Warn),
            ],
            indeterminate: vec![Indeterminate {
                rule: "ap_health.cpu_elevated_above_baseline",
                subject: None,
                reason: "too few clocked stat/device snapshots for a self-relative CPU baseline \
                         across this window: 2 sample(s) available, need at least 12 — \
                         insufficient history, not quiet"
                    .to_string(),
            }],
            rules_evaluated: Default::default(),
        };

        let rendered = render_human(&report);
        let crit_pos = rendered.find("CRIT   governance.crit_top").unwrap();
        let warn1_pos = rendered.find("WARN   governance.warn_first").unwrap();
        let warn2_pos = rendered.find("WARN   governance.warn_second").unwrap();
        let info_pos = rendered.find("INFO   governance.info_first").unwrap();
        let indet_pos = rendered
            .find("INDET  ap_health.cpu_elevated_above_baseline")
            .unwrap();
        assert!(
            crit_pos < warn1_pos
                && warn1_pos < warn2_pos
                && warn2_pos < info_pos
                && info_pos < indet_pos,
            "expected CRIT -> WARN (stable) -> INFO -> INDET order:\n{rendered}"
        );

        // Every prose/continuation line after the counts header must either start a
        // severity/INDET block in col 0 or leave the 7-char left gutter blank, and stay <= 100 cols.
        for line in rendered.lines().skip(2).filter(|l| !l.is_empty()) {
            assert!(
                line.chars().count() <= 100,
                "rendered line exceeded 100 cols ({}): {line:?}",
                line.chars().count()
            );
            let is_header = ["CRIT   ", "WARN   ", "INFO   ", "INDET  "]
                .iter()
                .any(|p| line.starts_with(p));
            if !is_header {
                assert!(
                    line.starts_with("       "),
                    "continuation line invaded 7-char severity gutter: {line:?}"
                );
            }
        }
    }
}
