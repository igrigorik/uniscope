//! Attribution and corroboration: the I20 layer over change detection.
//!
//! Every observed config change gets exactly one attribution:
//! - `Attributed(prediction)` — a ledger prediction covers it. The tool has
//!   no privileged knowledge of its own operator (T5): a change is
//!   intentional ONLY if someone pre-committed to it in writing.
//! - `AttributedToDevice(event)` — reserved for a device-plane event that
//!   accounts for a config change with matching values. Nothing constructs it
//!   yet; `attribute_one` says why.
//! - `Unattributed` — nobody claims it. Applies uniformly to WiFi Doctor, a
//!   human in the console, and the agent driving this tool.
//!
//! Corroboration is ORTHOGONAL and additive (I20): a field-level
//! `admin-activity` match upgrades a between-snapshots window to a timestamp
//! and possibly an actor; its ABSENCE across a provably gap-free, covered
//! window is itself the finding — `UnloggedChange`, the fingerprint of
//! something that does not log itself. The precondition is strict (I19a):
//! no Gap overlapping the window, and the feed demonstrably reaching both
//! ends. Otherwise the honest output is `EventsUnavailable`, never an
//! accusation.

use serde::Serialize;
use serde_json::Value;

use crate::diff::ChangeEvent;
use crate::events::StreamLine;

/// Clock-domain tolerance: event timestamps are controller-stamped, snapshot
/// windows are collector wall-clock. Assumed (not measured): both NTP-synced,
/// skew well under 5s. Applied only where widening is the SAFE direction —
/// finding more corroboration and withholding more accusations; never used
/// to loosen the UnloggedChange coverage precondition.
pub const CLOCK_SKEW_TOLERANCE_MS: u64 = 5_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Attribution {
    Attributed { prediction_id: String },
    AttributedToDevice { event_id: String, event_key: String },
    Unattributed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Corroboration {
    /// A field-level admin-plane record matches this change.
    EventFound {
        event_id: String,
        actor: Option<String>,
        occurred_at_ms: u64,
    },
    /// The admin plane is demonstrably silent: the all feed covers the whole
    /// window, gap-free, and carries no admin-plane change record in it.
    NoEventInWindow,
    /// We cannot tell, and say so: a Gap overlaps the window, or the feed
    /// does not reach both ends of it. Carries the reason.
    EventsUnavailable { reason: String },
    /// OUR field-detail collection does not reach the end of this window, so
    /// the vendor's silence cannot be distinguished from our own. Actionable by
    /// the operator, which is the whole reason it is a separate variant.
    /// Kept apart from `EventsUnavailable` because the remedy differs: stale
    /// coverage is fixed by running `collect`. A message that hedges between "the
    /// vendor did not log it" and "a sync is missing" leaves a real finding
    /// unreadable until someone syncs by hand.
    FieldCoverageStale {
        covered_through_ms: Option<u64>,
        /// Why coverage failed. The four arms do not mean the same thing to the
        /// operator: "never asked" and "asked too early" are fixed by running
        /// `collect`, while "the vendor pruned it before we looked" and "we recorded
        /// a hole here" are not fixable at all, and telling someone to re-run a
        /// command that cannot help is its own defect.
        reason: &'static str,
    },
    /// The vendor's field-level admin log DOES cover this window and does not
    /// name this field. A strictly stronger claim than `EventsUnavailable`, and
    /// the one that makes T4a measurable: the testimony is provably partial.
    VendorSilentOnField {
        covered_through_ms: u64,
        window_end_ms: u64,
    },
}

/// How far OUR field-detail collection reaches, and whether it reaches back far
/// enough to have seen the window at all.
///
/// `Option<u64>` rather than a two-variant enum: the same absence is already
/// spelled `Option<u64>` in `Cursor`, `StreamLine::synced_at_ms` and
/// `Gap::detected_at_ms`. Why coverage failed is carried separately, by
/// `FieldCoverageStale::reason`.
///
/// Coverage is the ASK time, never the newest row received. It also requires the
/// sidecar to hold something at or before the window's start: a sidecar whose
/// oldest record postdates the window was pruned by the vendor's ~4-week
/// retention before we ever looked, and reading that as "the vendor logged
/// nothing here" would accuse them of silence we simply never sampled. The all
/// feed applies the same floor check (`feed_state_over`).
///
/// A recorded `Gap` overlapping the window also disqualifies coverage, for the
/// same reason it disqualifies the all feed: a hole is a record, not a silence
/// (I19a). `backfill_category` records these whenever retention prunes past
/// the sidecar cursor. Malformed lines likewise disqualify coverage because a
/// damaged `Gap` or matching admin record cannot be ruled out (rule 3a).
///
/// Resolve append-only `Gap` records without mutating the log: an earlier
/// open-ended `Gap { from_ms, to_ms: None }` written when the controller floor
/// was empty is bounded when a *later* sync records a finite
/// `Gap { from_ms, to_ms: Some(end) }` from the same cursor high-water mark
/// once retained events resume. A later open-ended gap at the same `from_ms`
/// remains unbounded (`None`), and multiple finite records at the same
/// `from_ms` keep the widest conservative upper bound.
fn effective_gaps(lines: &[StreamLine]) -> Vec<(u64, Option<u64>)> {
    let mut by_from: std::collections::BTreeMap<u64, Option<u64>> =
        std::collections::BTreeMap::new();
    for line in lines {
        if let StreamLine::Gap { gap, .. } = line {
            by_from
                .entry(gap.from_ms)
                .and_modify(|existing| match (*existing, gap.to_ms) {
                    (None, Some(end)) => *existing = Some(end),
                    (Some(prev), Some(end)) => *existing = Some(prev.max(end)),
                    (_, None) => *existing = None,
                })
                .or_insert(gap.to_ms);
        }
    }
    by_from.into_iter().collect()
}

/// Why `field_detail_covers` said no. Distinguishing these matters because two
/// are fixable by the operator and the rest are not.
fn coverage_gap_reason(evidence: &EventEvidence, window: Window) -> &'static str {
    if evidence.admin_activity_anomalies > 0 {
        return "the field-level admin-activity log contains malformed line(s) (crash evidence) — a damaged Gap or matching record cannot be ruled out, so vendor silence cannot be asserted";
    }
    let Some(asked_at) = evidence.admin_activity_synced_at_ms else {
        return "we have no record of ever asking for field-level detail — run `collect --events`";
    };
    if asked_at < window.end_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
        return "our last field-level sync predates the end of this window — run `collect --events`, then re-run this diff";
    }
    let search_start = window.start_ms.saturating_sub(CLOCK_SKEW_TOLERANCE_MS);
    let search_end = window.end_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
    for (from_ms, to_ms) in effective_gaps(&evidence.admin_activity) {
        let gap_end = to_ms.unwrap_or(u64::MAX);
        if from_ms <= search_end && gap_end >= search_start {
            return "we recorded a hole in the field-level log across this window; it cannot be filled by re-syncing";
        }
    }
    // Reached only when the sidecar does not stretch back far enough. The
    // vendor prunes these surfaces on a rolling window, so re-syncing will not
    // recover it — saying "run collect" here would be advice that cannot work.
    "our field-level log does not reach back to the start of this window; the vendor prunes it on a rolling ~4-week window, so this interval is gone"
}

fn field_detail_covers(evidence: &EventEvidence, window: Window) -> Option<u64> {
    if evidence.admin_activity_anomalies > 0 {
        return None;
    }
    let asked_at = evidence.admin_activity_synced_at_ms?;
    // The match search widens by the skew tolerance, so coverage must reach the
    // same widened edge. Otherwise the tool accuses the vendor over a tail it
    // never read.
    if asked_at < window.end_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) {
        return None;
    }
    let search_start = window.start_ms.saturating_sub(CLOCK_SKEW_TOLERANCE_MS);
    let search_end = window.end_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS);
    for (from_ms, to_ms) in effective_gaps(&evidence.admin_activity) {
        let gap_end = to_ms.unwrap_or(u64::MAX);
        if from_ms <= search_end && gap_end >= search_start {
            return None;
        }
    }
    let mut oldest: Option<u64> = None;
    for line in &evidence.admin_activity {
        if let StreamLine::Event { ts_ms, .. } = line {
            oldest = Some(oldest.map_or(*ts_ms, |o: u64| o.min(*ts_ms)));
        }
    }
    // An empty sidecar cannot establish that it reaches back before the window,
    // so it cannot license the accusation either — even with a fresh ask.
    // The match search reads from `start - tolerance`, so coverage must reach
    // the same widened edge. I23a argues this for the forward edge; the same
    // argument applies to this one.
    match oldest {
        Some(o) if o <= search_start => Some(asked_at),
        _ => None,
    }
}

/// One change, attributed and corroborated. `unlogged` is the headline
/// finding: a real config delta that nothing on the event plane recorded,
/// asserted only under the strict precondition.
#[derive(Debug, Clone, Serialize)]
pub struct AttributedChange {
    #[serde(flatten)]
    pub change: ChangeEvent,
    pub attribution: Attribution,
    pub corroboration: Corroboration,
    pub unlogged: bool,
    /// Suppressed from the default HUMAN view by a `[[quiet]]` rule. Always
    /// present in JSON and always in the drift hash and raw log: muting can
    /// hide a change from a person, never from the record (I22).
    // No serde default: this struct is Serialize-only, so a default would be
    // dead weight dressed as a decision.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub quiet: bool,
    /// The operator's own reason for the mute, echoed under `--all`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quiet_why: Option<String>,
    /// A mute that has passed its `expires` date. The change is LOUD again and
    /// says why, so a resurfacing change is not mistaken for new drift.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mute_expired: Option<String>,
    /// What the operator told us about this subject.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

/// A ledger prediction's coverage claim (read side; `predict` writes them).
/// Wire format: one JSON object per ledger.jsonl line with
/// `{"kind":"prediction","id":"note-…","recorded_at_ms":…,
///   "covers":[{"surface":…,"path":…,"entity":…?}], …}`.
/// Other fields belong to `predict` and `grade`; attribution reads only what
/// it needs and ignores the rest.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Prediction {
    pub id: String,
    pub recorded_at_ms: u64,
    /// How long this record's CLAIM stays live, in ms.
    ///
    /// Without it a claim never expires: one record claiming a path with
    /// `entity` omitted would silence that path's alarm forever, on every
    /// device.
    ///
    /// Always written by `predict`. `Option` only because `claim_live_at`
    /// treats absence as unbounded, which is a state no writer can produce —
    /// it exists so a hand-edited ledger degrades loudly in one place rather
    /// than quietly everywhere.
    // Absent means unbounded, which the reader states.
    pub claim_valid_ms: Option<u64>,
    pub covers: Vec<Coverage>,
    /// What was believed when the prediction was made. Prose, NEVER graded.
    /// It exists so a future reader knows what was believed while being wrong —
    /// the hypothesis is judgment and the prediction is arithmetic, and this
    /// field is where that line is drawn.
    pub hypothesis: Option<String>,
    /// The falsifiable half. `None` is only legal on records predating this
    /// field; `predict` requires one.
    pub expects: Option<Expectation>,
    /// Optional link to an existing prediction id when this record serves as a
    /// control-subject check for that experiment.
    #[serde(default)] // CONFIG-DEFAULT-OK: absent on older ledger entries
    #[serde(skip_serializing_if = "Option::is_none")]
    pub control_of: Option<String>,
}

/// Baseline spread of the predicted metric at record time, computed from
/// settled points in the log before the experiment runs.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct BaselineDispersion {
    pub samples: usize,
    pub min: f64,
    #[serde(default)] // CONFIG-DEFAULT-OK: absent on older ledger entries
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p10: Option<f64>,
    pub q25: f64,
    pub median: f64,
    pub q75: f64,
    #[serde(default)] // CONFIG-DEFAULT-OK: absent on older ledger entries
    #[serde(skip_serializing_if = "Option::is_none")]
    pub p90: Option<f64>,
    pub max: f64,
    pub iqr: f64,
    #[serde(default)] // CONFIG-DEFAULT-OK: absent for one-sided bounds or zero IQR
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band_to_iqr_ratio: Option<f64>,
}

/// One falsifiable statement about a measurement. Exactly one per record: N
/// expectations can be "partially right", and partial credit corrupts a track
/// record.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Expectation {
    /// A `series` metric name.
    pub metric: String,
    /// The subject that metric is addressed by — a MAC.
    pub subject: String,
    /// The statistic. Required and never defaulted: a number without a declared
    /// aggregation is not a measurement.
    pub stat: String,
    pub below: Option<f64>,
    pub above: Option<f64>,
    /// Minimum settled samples for a verdict. Required and never defaulted:
    /// without it, "reads 1000 in every snapshot" passes on an empty corpus,
    /// which is rule 3a exactly.
    pub min_samples: usize,
    /// Absolute deadline, from the LOG's clock at record time — never wall
    /// clock, so the same log grades the same way on any day.
    pub deadline_ms: u64,
    /// Baseline spread of settled points at predict time, so `grade` can show
    /// how tight or wide the predicted band was relative to natural variance.
    #[serde(default)] // CONFIG-DEFAULT-OK: absent on older ledger entries
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineDispersion>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Coverage {
    pub surface: String,
    pub path: String,
    /// When present, the prediction is scoped to one row; absent = any
    /// entity on that surface+path (a coherent multi-AP channel plan is ONE
    /// experiment — I18).
    pub entity: Option<String>,
}

/// Append one prediction to the ledger, atomically.
///
/// The ledger is append-only and there is no revision path: no edit, no
/// supersede, no delete. That is the entire point of a pre-commitment, and it
/// is why `grade` can mean anything later.
///
/// HONEST LIMIT, stated because the docs elsewhere overclaim it: this is a
/// convention, not enforcement. `ledger.jsonl` is an ordinary file and anything
/// that can run this binary can also write that file directly. What the tool
/// buys is that the correct thing is the easy thing, that `recorded_at_ms` and
/// `id` come from the tool rather than the caller, and that a claim which
/// cannot fail is refused before it is written.
pub fn append_prediction(ledger: &std::path::Path, prediction: &Prediction) -> Result<(), String> {
    use std::io::Write;
    #[derive(Serialize)]
    struct TaggedPrediction<'a> {
        kind: &'static str,
        #[serde(flatten)]
        inner: &'a Prediction,
    }
    let line = serde_json::to_string(&TaggedPrediction {
        kind: "prediction",
        inner: prediction,
    })
    .map_err(|e| format!("serialise: {e}"))?;
    let _lock = if let Some(dir) = ledger.parent().filter(|p| !p.as_os_str().is_empty()) {
        Some(crate::log::SiteLock::acquire(dir).map_err(|e| format!("ledger lock: {e}"))?)
    } else {
        None
    };
    let (existing, _) = read_ledger(ledger)?;
    if existing.iter().any(|p| p.id == prediction.id) {
        return Err(format!(
            "prediction {} already exists in ledger — refusing duplicate record",
            prediction.id
        ));
    }
    let needs_terminator = crate::events::file_needs_newline_terminator(ledger)
        .map_err(|e| format!("ledger tail check: {e}"))?;
    let mut payload = String::with_capacity(line.len() + 2);
    if needs_terminator {
        payload.push('\n');
    }
    payload.push_str(&line);
    payload.push('\n');
    // O_APPEND on a single write under the line length is atomic on the
    // platforms this runs on, and a torn line stays visible as skipped evidence
    // rather than gluing onto and corrupting the next appended prediction.
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(ledger)
        .map_err(|e| format!("ledger open: {e}"))?;
    crate::log::set_private_file_perms(ledger).map_err(|e| format!("ledger perms: {e}"))?;
    f.write_all(payload.as_bytes())
        .map_err(|e| format!("ledger append: {e}"))?;
    f.sync_all().map_err(|e| format!("ledger fsync: {e}"))?;
    Ok(())
}

/// Read predictions from ledger.jsonl. Unparseable lines are counted, never
/// fatal (the ledger may hold other record kinds; attribution skips what it
/// does not understand rather than refusing the whole file).
pub fn read_ledger(path: &std::path::Path) -> Result<(Vec<Prediction>, usize), String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((Vec::new(), 0)),
        Err(e) => return Err(format!("ledger unreadable: {e}")),
    };
    let mut predictions = Vec::new();
    let mut skipped = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let value: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        if value.get("kind").and_then(Value::as_str) == Some("prediction") {
            match serde_json::from_value::<Prediction>(value) {
                Ok(p) => predictions.push(p),
                Err(_) => skipped += 1,
            }
        }
        // Other record kinds are not attribution's business.
    }
    Ok((predictions, skipped))
}

/// The window a diff pair bounds, in controller wall-clock ms.
#[derive(Debug, Clone, Copy)]
pub struct Window {
    pub start_ms: u64,
    pub end_ms: u64,
}

/// Everything attribution consults about the event plane. Surfaces stay
/// separate (ids are per-surface artifacts and are never merged); the all
/// feed additionally carries the gap/coverage evidence.
pub struct EventEvidence {
    pub all_feed: Vec<StreamLine>,
    pub admin_activity: Vec<StreamLine>,
    pub device_alert: Vec<StreamLine>,
    /// When we last ASKED the controller for the field-detail sidecar, from its
    /// own stamp file — NOT inferred from the rows, because a sync that finds
    /// nothing new appends nothing and so cannot record the ask. `None` = we do
    /// not know, which never counts as coverage (rule 3).
    pub admin_activity_synced_at_ms: Option<u64>,
    /// When the `all` feed was last SUCCESSFULLY POLLED, from `cursor.json`'s
    /// `last_synced_at_ms` — not inferred from the rows.
    ///
    /// The distinction is the whole point, and it applies to the sidecar
    /// surfaces too: a sync that finds nothing new appends nothing, so
    /// THE ROWS CANNOT RECORD THE ASK. Coverage is a property of when we looked,
    /// not of what came back. The newest row's `synced_at_ms` falls behind the
    /// cursor whenever the network is quiet (Measured: 85 minutes behind after
    /// a run of polls that appended nothing), and reading it as coverage would
    /// report "no sync has run past the window end" when one has.
    ///
    /// `None` ⇐ no cursor on disk (rule 3: absence propagates, and an absent
    /// cursor is not a fresh one).
    pub all_feed_synced_at_ms: Option<u64>,
    /// Count of malformed (unparseable) non-empty lines in `events/all.jsonl`
    /// (crash/corruption evidence, rule 3a). Any non-zero count withholds
    /// `NoEventInWindow` / `UNLOGGED`, because a damaged `Gap` or admin-plane
    /// record could be the missing event.
    pub all_feed_anomalies: usize,
    /// Count of malformed (unparseable) non-empty lines in the
    /// `admin-activity` sidecar. Any non-zero count withholds
    /// `VendorSilentOnField`, because a damaged `Gap` or matching field-level
    /// admin record cannot be ruled out.
    pub admin_activity_anomalies: usize,
}

/// Attribute and corroborate every change. Pure over its inputs (I14 spirit:
/// no I/O, no clock).
pub fn attribute(
    changes: Vec<ChangeEvent>,
    predictions: &[Prediction],
    evidence: &EventEvidence,
    window: Window,
) -> Vec<AttributedChange> {
    let feed_state = feed_state_over(
        &evidence.all_feed,
        evidence.all_feed_synced_at_ms,
        evidence.all_feed_anomalies,
        window,
    );
    changes
        .into_iter()
        .map(|change| attribute_one(change, predictions, evidence, window, &feed_state))
        .collect()
}

/// Has our coverage of the event plane reached past the window's end?
///
/// Takes the MAX of the cursor's ask-time and the newest row's ask-time, which
/// is monotone in both and cannot under-claim:
///
/// * Normally the cursor is the fresher fact — it is written after every
///   successful sync, including the ones that append nothing.
/// * After a crash between append and cursor write, the ROWS are fresher. That
///   window is real and `tests/events_sync.rs` exists for it, so taking the
///   cursor alone would regress it.
///
/// It cannot over-claim either: both values are stamped only when a poll
/// actually completed, so the max of two real asks is the latest real ask.
fn feed_state_over(
    feed: &[StreamLine],
    cursor_synced_at_ms: Option<u64>,
    anomalies: usize,
    window: Window,
) -> Result<(), String> {
    if anomalies > 0 {
        return Err(format!(
            "{anomalies} malformed line(s) in all.jsonl (crash evidence) — a damaged Gap or \
             admin-plane event cannot be ruled out, so silence cannot be asserted"
        ));
    }
    for (from_ms, to_ms) in effective_gaps(feed) {
        let gap_end = to_ms.unwrap_or(u64::MAX);
        if from_ms <= window.end_ms && gap_end >= window.start_ms {
            return Err(format!(
                "a recorded Gap [{from_ms} … {}] overlaps the window — retention outran the \
                 cursor there, and no rule may treat that interval as observed",
                to_ms.map_or("∞".to_string(), |t| t.to_string())
            ));
        }
    }
    let mut oldest_event: Option<u64> = None;
    let mut newest_sync: Option<u64> = None;
    for line in feed {
        if let StreamLine::Event {
            ts_ms,
            synced_at_ms,
            ..
        } = line
        {
            oldest_event = Some(oldest_event.map_or(*ts_ms, |o| o.min(*ts_ms)));
            if let Some(s) = synced_at_ms {
                newest_sync = Some(newest_sync.map_or(*s, |n| n.max(*s)));
            }
        }
    }
    let Some(oldest) = oldest_event else {
        return Err("the event feed is empty".to_string());
    };
    if oldest > window.start_ms {
        return Err(format!(
            "the event feed's oldest record ({oldest}) is newer than the window start \
             ({}) — the feed did not exist for part of this interval",
            window.start_ms
        ));
    }
    // The ask, from whichever source looked more recently.
    let newest_sync = match (newest_sync, cursor_synced_at_ms) {
        (Some(rows), Some(cur)) => Some(rows.max(cur)),
        (a, b) => a.or(b),
    };
    match newest_sync {
        Some(s) if s >= window.end_ms => Ok(()),
        Some(s) => Err(format!(
            "no sync has run past the window end ({}); the newest completed sync was {s} — \
             silence about this interval is not yet meaningful",
            window.end_ms
        )),
        None => Err(
            "the feed carries no sync timestamps; coverage past the window end is unprovable"
                .to_string(),
        ),
    }
}

fn attribute_one(
    change: ChangeEvent,
    predictions: &[Prediction],
    evidence: &EventEvidence,
    window: Window,
    feed_state: &Result<(), String>,
) -> AttributedChange {
    // --- Corroboration: field-level admin-activity match, either surface's
    // spelling of the records (backfill carries updates[]; the all feed's
    // MADE_CHANGES rows do not and therefore cannot field-match).
    let corroboration = match find_admin_match(&change, &evidence.admin_activity, window) {
        AdminMatch::Withheld(reason) => Corroboration::EventsUnavailable {
            reason: reason.to_string(),
        },
        AdminMatch::One(event_id, actor, occurred_at_ms) => Corroboration::EventFound {
            event_id,
            actor,
            occurred_at_ms,
        },
        // Two records both field-match (values abstaining — e.g. an x_ path
        // changed twice in one window): asserting either timestamp as THE
        // moment would be exactness we do not have. Withhold, say why.
        AdminMatch::Ambiguous(n) => Corroboration::EventsUnavailable {
            reason: format!(
                "{n} admin records field-match this change in the window — exact \
                 correspondence is ambiguous and no single timestamp can be asserted"
            ),
        },
        // The all feed is a superset of the sidecars (Measured on one
        // deployment). The admin-plane change kinds are MADE_CHANGES_* and
        // REMOVED_ENTITY. ADMIN_ACCESS is a login — its `updates` list was empty
        // on every observed record — and is excluded so a mere console login
        // cannot suppress the
        // tripwire). Over a covered, gap-free window, silence on the change
        // kinds is the honest basis for NoEventInWindow; change-kind rows
        // without a field match mean the plane was awake and the detail
        // lives in a backfill we may not hold — EventsUnavailable,
        // conservative, never an accusation on a surface we lack (I19a).
        AdminMatch::None => match feed_state {
            Ok(()) => {
                if feed_has_admin_plane_rows(&evidence.all_feed, window) {
                    // The admin plane was awake in this window but no
                    // field-level record names this field. TWO different facts
                    // hide behind that, with different remedies, and the tool
                    // can just check which one it is instead of hedging:
                    // does OUR field-detail collection reach the end of the
                    // window?
                    match field_detail_covers(evidence, window) {
                        Some(t) => Corroboration::VendorSilentOnField {
                            covered_through_ms: t,
                            window_end_ms: window.end_ms,
                        },
                        // Not covered, for ANY reason — never asked, asked too
                        // early, sidecar pruned past the window, or a recorded
                        // hole across it. All of them mean the same thing to the
                        // operator and none of them licenses accusing the
                        // vendor (rule 3).
                        None => Corroboration::FieldCoverageStale {
                            covered_through_ms: evidence.admin_activity_synced_at_ms,
                            reason: coverage_gap_reason(evidence, window),
                        },
                    }
                } else {
                    Corroboration::NoEventInWindow
                }
            }
            Err(reason) => Corroboration::EventsUnavailable {
                reason: reason.clone(),
            },
        },
    };

    // --- Attribution: the ledger, or nothing (T5). Nothing constructs
    // `AttributedToDevice` yet, for two reasons. Radar displaces the operating
    // channel, not the stored configuration, so a radar hit produces no config
    // change to attribute (Reasoned); it is visible through the
    // `channel_not_in_effect` rule instead. And AP_CHANGED_CHANNELS events echo
    // admin-plane channel writes (Measured), so
    // matching them here would relabel a change made by a person or by the
    // optimizer as a device event and suppress the unattributed finding this
    // project exists to make. The variant stays in the model because I20
    // requires the state; a firmware-default or band-steering write may earn
    // it a constructor once one is measured writing configuration.
    //
    // A claim is live from when it was recorded until it expires. Without the
    // upper bound, one record with `entity` omitted would silence that path's
    // alarm forever, on every device.
    //
    // The claim must predate the window it attributes into — `start_ms`, not
    // `end_ms`. Bounding on the end would let a claim recorded at 18:07
    // attribute a change from a `--since 24h` window that began the previous
    // day. That is post-hoc claiming, and "recorded before the outcome was
    // known" is the only property that makes the ledger worth keeping.
    //
    // It does not break the intended flow: predict at T (dated from the newest
    // snapshot), make the change, collect, then `diff` against the previous
    // snapshot gives a window starting at T.
    //
    // Residual, stated because it cannot be closed from here: within one
    // window the tool proves the claim preceded OBSERVATION, not that it
    // preceded the change itself. Snapshot cadence is the resolution.
    let attribution = if let Some(p) = predictions.iter().find(|p| {
        p.recorded_at_ms <= window.start_ms && claim_live_at(p, window.end_ms) && covers(p, &change)
    }) {
        Attribution::Attributed {
            prediction_id: p.id.clone(),
        }
    } else {
        Attribution::Unattributed
    };

    // UnloggedChange: a real delta, nobody claims it, and the admin plane was
    // provably silent over a covered, gap-free window.
    let unlogged = matches!(attribution, Attribution::Unattributed)
        && matches!(corroboration, Corroboration::NoEventInWindow);

    AttributedChange {
        change,
        attribution,
        corroboration,
        unlogged,
        // Presentation, applied by `apply_operator_rules` in a separate pass:
        // attribution decides what is true, the operator's rules decide what is
        // shown, and a mute must never be able to reach in here.
        quiet: false,
        quiet_why: None,
        mute_expired: None,
        context: None,
    }
}

/// Is this claim still live at `at_ms`?
///
/// A record with no `claim_valid_ms` is unbounded. `predict` never writes
/// one; only a hand-edited ledger can.
fn claim_live_at(p: &Prediction, at_ms: u64) -> bool {
    match p.claim_valid_ms {
        Some(w) => at_ms <= p.recorded_at_ms.saturating_add(w),
        None => true,
    }
}

/// Does this prediction claim this change? The temporal half of T5 is
/// enforced by the caller: a prediction recorded after the window opens
/// cannot attribute. Residual: within one window, filing after changing is
/// indistinguishable from pre-commitment at snapshot resolution.
fn covers(prediction: &Prediction, change: &ChangeEvent) -> bool {
    prediction.covers.iter().any(|c| {
        c.surface == change.surface
            && c.path == change.path
            && c.entity.as_ref().is_none_or(|e| {
                Some(e.as_str()) == change.entity.as_deref()
                    || Some(e.as_str()) == change.entity_key.as_deref()
            })
    })
}

/// Optional target identity hints carried by an `admin-activity` record.
/// When present alongside a change's `entity` or `entity_key`, corroboration
/// requires at least one hint to match so concurrent identical edits on two
/// devices corroborate 1-to-1 instead of colliding as `Ambiguous`, and a
/// target-tagged record for device B can never corroborate device A.
fn admin_target_hints(record: &Value) -> Vec<&str> {
    let mut hints = Vec::new();
    let meta = record.get("meta");
    let dev = record.get("parameters").and_then(|p| p.get("DEVICE"));
    for candidate in [
        meta.and_then(|m| m.get("display_property_value"))
            .and_then(Value::as_str),
        meta.and_then(|m| m.get("object_id"))
            .and_then(Value::as_str),
        dev.and_then(|d| d.get("id")).and_then(Value::as_str),
        dev.and_then(|d| d.get("name")).and_then(Value::as_str),
    ] {
        if let Some(s) = candidate.filter(|s| !s.is_empty()) {
            hints.push(s);
        }
    }
    hints
}

fn identity_matches(a: &str, b: &str) -> bool {
    if let (Ok(ma), Ok(mb)) = (crate::types::Mac::parse(a), crate::types::Mac::parse(b)) {
        ma == mb
    } else {
        a == b
    }
}

/// Field-level admin-activity match: a record in-window whose updates[]
/// names this change's path — and when the record carries values, they must
/// AGREE with the observed delta (a same-path record with different values
/// is a different change, not corroboration). When the record carries target
/// identity hints and the change carries `entity` or `entity_key`, at least
/// one target hint must match.
fn find_admin_match(
    change: &ChangeEvent,
    admin_activity: &[StreamLine],
    window: Window,
) -> AdminMatch {
    let mut matches: Vec<(String, Option<String>, u64)> = Vec::new();
    for line in admin_activity {
        let StreamLine::Event {
            id, ts_ms, record, ..
        } = line
        else {
            continue;
        };
        if ts_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) < window.start_ms
            || *ts_ms > window.end_ms + CLOCK_SKEW_TOLERANCE_MS
        {
            continue;
        }
        let target_hints = admin_target_hints(record);
        if !target_hints.is_empty() && (change.entity.is_some() || change.entity_key.is_some()) {
            let target_matches = target_hints.iter().any(|hint| {
                change
                    .entity
                    .as_deref()
                    .is_some_and(|e| identity_matches(hint, e))
                    || change
                        .entity_key
                        .as_deref()
                        .is_some_and(|k| identity_matches(hint, k))
            });
            if !target_matches {
                continue;
            }
        }
        let mut matches_field = false;
        let mut saw_value_withheld_on_path = false;
        if let Some(updates) = record.get("updates").and_then(Value::as_array) {
            for u in updates {
                if u.get("property_path").and_then(Value::as_str) != Some(change.path.as_str()) {
                    continue;
                }
                let val_withheld =
                    u.get("uniscope_value_withheld").and_then(Value::as_bool) == Some(true);
                let side_is_unredacted = |side: Option<&Value>| {
                    side.is_some_and(|v| v.as_str().is_none_or(|s| !s.starts_with("<redacted:")))
                };
                if val_withheld
                    && (side_is_unredacted(change.from.as_ref())
                        || side_is_unredacted(change.to.as_ref()))
                {
                    // Withholding an update's values must never upgrade a
                    // potentially disagreeing unredacted side into a match.
                    saw_value_withheld_on_path = true;
                    continue;
                }
                if values_agree(u.get("old_value"), change.from.as_ref())
                    && values_agree(u.get("new_value"), change.to.as_ref())
                {
                    matches_field = true;
                    break;
                }
            }
        }
        if saw_value_withheld_on_path && !matches_field {
            return AdminMatch::Withheld(
                "admin-activity record for this path had secret value(s) withheld at capture; \
                 cannot verify value agreement",
            );
        }
        if !matches_field
            && record
                .get("uniscope_updates_withheld")
                .and_then(Value::as_bool)
                == Some(true)
        {
            return AdminMatch::Withheld(
                "collection withheld malformed or secret-path update(s) in this window; \
                 cannot establish a unique match or vendor silence",
            );
        }
        if matches_field {
            // Controlled API and browser-console writes both recorded
            // meta.actor=API. Prefer the admin name because that literal does
            // not establish transport; retain it only as the absent-admin fallback.
            let actor = record
                .get("admin")
                .and_then(|a| a.get("name"))
                .and_then(Value::as_str)
                .map(String::from)
                .or_else(|| {
                    record
                        .get("meta")
                        .and_then(|m| m.get("actor"))
                        .and_then(Value::as_str)
                        .map(String::from)
                });
            matches.push((id.clone(), actor, *ts_ms));
        }
    }
    match matches.len() {
        0 => AdminMatch::None,
        1 => {
            let (id, actor, ts) = matches.remove(0);
            AdminMatch::One(id, actor, ts)
        }
        n => AdminMatch::Ambiguous(n),
    }
}

enum AdminMatch {
    Withheld(&'static str),
    None,
    One(String, Option<String>, u64),
    Ambiguous(usize),
}

/// Value agreement with redaction honesty: a redacted side (x_* values never
/// enter reports) cannot be compared and does not veto the match — the path
/// match carries it. Absent-on-either-side likewise abstains.
fn values_agree(event_side: Option<&Value>, change_side: Option<&Value>) -> bool {
    match (event_side, change_side) {
        (Some(e), Some(c)) => {
            if c.as_str().is_some_and(|s| s.starts_with("<redacted:")) {
                true
            } else {
                e == c
            }
        }
        _ => true, // one side silent: abstain rather than veto
    }
}

fn feed_has_admin_plane_rows(feed: &[StreamLine], window: Window) -> bool {
    feed.iter().any(|line| {
        matches!(line, StreamLine::Event { ts_ms, record, .. }
            if ts_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) >= window.start_ms
            && *ts_ms <= window.end_ms + CLOCK_SKEW_TOLERANCE_MS
            && record.get("key").and_then(Value::as_str)
                .is_some_and(|k| k.starts_with("MADE_CHANGES") || k == "REMOVED_ENTITY"))
    })
}

/// The attributed diff report: schema, both anchors, changes and notes, with
/// each change carrying its attribution.
#[derive(Debug, Serialize)]
pub struct AttributedDiffReport {
    pub schema: u32,
    pub baseline: crate::diff::DiffAnchor,
    pub target: crate::diff::DiffAnchor,
    pub changes: Vec<AttributedChange>,
    pub surface_notes: Vec<String>,
}

/// Apply the operator's `[[quiet]]` and `[[context]]` rules to an attributed
/// change set, and return the `[[quiet]]` patterns that matched NOTHING.
///
/// Separate pass, deliberately: attribution decides what is TRUE and this
/// decides what is SHOWN, and keeping the second out of the first means a mute
/// can never alter a classification.
///
/// The zero-match return is the honest completion of an argument the first
/// draft got half right — see `quiet::unmatched_rules`. A rule that does
/// nothing is the failure this feature actually produces, and in the
/// `quiet = false` direction it fails silently and makes the tool quieter than
/// the operator wrote.
///
/// `target_collected_at_ms` is not optional: expiry cannot be evaluated without
/// the snapshot's own clock, and coalescing "no clock" into "not expired" would
/// make an expired mute permanent and silent (rule 3). `diff` proves the clock
/// before calling.
pub fn apply_operator_rules(
    changes: &mut [AttributedChange],
    ruleset: &crate::ruleset::Ruleset,
    target_collected_at_ms: u64,
) -> Vec<String> {
    let snapshot_date = crate::quiet::date_of_ms(target_collected_at_ms);
    let mut matched = vec![0usize; ruleset.quiet.len()];
    for ac in changes.iter_mut() {
        let subject = crate::quiet::change_subject(&ac.change);
        let verdict = crate::quiet::quiet_verdict(&subject, ruleset, snapshot_date, &mut matched);
        ac.quiet = verdict.quiet;
        ac.quiet_why = verdict.why;
        ac.mute_expired = verdict.expired;
        ac.context =
            crate::quiet::context_for(&crate::quiet::change_context_keys(&ac.change), ruleset)
                .and_then(|c| c.text);
    }
    crate::quiet::unmatched_rules(ruleset, &matched)
}

/// One change's corroboration line, rendered to a sink so the caller can
/// compare it against what it already printed. A window with 35 changes can
/// produce 34 identical sentences around the one finding that matters
/// (Measured); a sentence repeated 34 times is not 34 findings.
fn render_corroboration(sink: &mut String, ac: &AttributedChange) {
    match &ac.corroboration {
        Corroboration::EventFound {
            event_id,
            actor,
            occurred_at_ms,
        } => sink.push_str(&format!(
            "    ↳ corroborated by event {} (actor: {}) at {}\n",
            crate::quiet::sanitize_terminal(event_id),
            crate::quiet::sanitize_terminal(actor.as_deref().unwrap_or("unknown")),
            crate::quiet::fmt_utc_ms(*occurred_at_ms)
        )),
        Corroboration::NoEventInWindow => {
            if matches!(ac.attribution, Attribution::Unattributed) {
                sink.push_str("    ↳ no prediction in the ledger accounts for this change\n");
            }
            if ac.unlogged {
                sink.push_str(
                    "    ↳ UNLOGGED: no admin-plane event in a gap-free window covering \
                     this interval.\n      This is the strongest statement here, and it has a \
                     precondition the tool cannot check: that the field is a SETTING. An \
                     unclassified reading that moves on its own draws this same marker — see \
                     `coverage.classification` in `check` for how many fields are unclassified.\n",
                );
            }
        }
        Corroboration::EventsUnavailable { reason } => sink.push_str(&format!(
            "    ↳ events unavailable: {}\n",
            crate::quiet::sanitize_terminal(reason)
        )),
        Corroboration::FieldCoverageStale {
            covered_through_ms,
            reason,
        } => {
            // The reason carries the remedy, because the four arms do not share
            // one: two are fixed by re-syncing and two are not.
            let asked = match covered_through_ms {
                Some(t) => format!("last asked {}", crate::quiet::fmt_utc_ms(*t)),
                None => "never asked".to_string(),
            };
            sink.push_str(&format!(
                "    ↳ an admin change happened here and we cannot name the field: \
                 {reason} ({asked})\n"
            ));
        }
        Corroboration::VendorSilentOnField {
            covered_through_ms,
            window_end_ms,
        } => {
            // The strongest claim the tool makes shows the most metrology, not
            // the least (rule 5): its window and its coverage are printed.
            sink.push_str(&format!(
                "    ↳ our field-level log covers through {} (window ends {}) and names no \
                 change to this field\n",
                crate::quiet::fmt_utc_ms(*covered_through_ms),
                crate::quiet::fmt_utc_ms(*window_end_ms)
            ));
        }
    }
}

/// Before/after `series` median comparison for one metric on a device whose
/// config changed in a diff window. Always labeled correlational unless a
/// pre-committed prediction attributes the change.
#[derive(Debug, Clone, Serialize)]
pub struct MetricDelta {
    pub metric: String,
    pub unit: String,
    pub subject: String,
    pub before_median: f64,
    pub before_samples: usize,
    pub after_median: f64,
    pub after_samples: usize,
    pub delta: f64,
    pub basis: String,
}

fn lookup_device_path<'a>(row: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = row;
    for segment in path.split('.') {
        if let Some((field, rest)) = segment.split_once('[') {
            let key = rest.strip_suffix(']')?;
            if !field.is_empty() {
                cur = cur.get(field)?;
            }
            let arr = cur.as_array()?;
            cur = arr
                .iter()
                .find(|el| crate::log::nested_row_key(el).as_deref() == Some(key))
                .or_else(|| key.parse::<usize>().ok().and_then(|i| arr.get(i)))?;
        } else {
            cur = cur.get(segment)?;
        }
    }
    Some(cur)
}

/// Compact per-snapshot extract for [`CorrelationAccumulator`], produced inside
/// streaming worker threads so full `Snapshot` JSON trees drop immediately.
pub struct CorrelationSnapshotExtract {
    collected_at_ms: Option<u64>,
    retry: crate::series::SnapshotMetricRows,
    cpu: crate::series::SnapshotMetricRows,
    uplink: crate::series::SnapshotMetricRows,
    window_obs: Vec<(usize, Option<Value>)>,
}

/// Read-only extraction plan shared across worker threads for `diff --with-metrics`.
pub struct CorrelationPlan<'a> {
    changes: &'a [AttributedChange],
    window: Window,
    target_macs: std::collections::BTreeSet<String>,
}

impl<'a> CorrelationPlan<'a> {
    pub fn new(changes: &'a [AttributedChange], window: Window) -> Self {
        let target_macs: std::collections::BTreeSet<String> = changes
            .iter()
            .filter(|ac| ac.change.surface == "stat_device")
            .filter_map(|ac| ac.change.entity_key.clone())
            .collect();
        CorrelationPlan {
            changes,
            window,
            target_macs,
        }
    }

    pub fn has_targets(&self) -> bool {
        !self.target_macs.is_empty()
    }

    /// Response surfaces needed by `--with-metrics` correlation.
    pub fn needed_surface(name: &str) -> bool {
        matches!(name, "report_hourly_ap" | "stat_device")
    }

    pub fn extract_snapshot(
        &self,
        input: &crate::series::SeriesInput<'_>,
    ) -> CorrelationSnapshotExtract {
        let retry =
            crate::series::extract_metric_rows_filtered(input, &crate::series::RETRY_SPEC, |id| {
                self.target_macs.contains(id)
            });
        let cpu =
            crate::series::extract_metric_rows_filtered(input, &crate::series::CPU_SPEC, |id| {
                self.target_macs.contains(id)
            });
        let uplink = crate::series::extract_metric_rows_filtered(
            input,
            &crate::series::UPLINK_SPEED_SPEC,
            |id| self.target_macs.contains(id),
        );

        let mut window_obs = Vec::new();
        if let Some(t) = input.collected_at_ms
            && t >= self.window.start_ms
            && t <= self.window.end_ms
            && let Some(rows) = input
                .responses
                .get("stat_device")
                .and_then(|v| v.get("data"))
                .and_then(Value::as_array)
        {
            for (idx, ac) in self.changes.iter().enumerate() {
                if ac.change.surface != "stat_device" {
                    continue;
                }
                let Some(mac) = ac.change.entity_key.as_deref() else {
                    continue;
                };
                if let Corroboration::EventFound { occurred_at_ms, .. } = ac.corroboration
                    && occurred_at_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS)
                        >= self.window.start_ms
                    && occurred_at_ms <= self.window.end_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS)
                {
                    continue;
                }
                if let Some(row) = rows
                    .iter()
                    .find(|r| r.get("mac").and_then(Value::as_str) == Some(mac))
                {
                    window_obs.push((idx, lookup_device_path(row, &ac.change.path).cloned()));
                }
            }
        }

        CorrelationSnapshotExtract {
            collected_at_ms: input.collected_at_ms,
            retry,
            cpu,
            uplink,
            window_obs,
        }
    }
}

/// Streaming accumulator for `diff --with-metrics` before/after series
/// correlation (`ap.tx_retry_pct`, `device.cpu_pct`, `device.uplink_speed_mbps`).
pub struct CorrelationAccumulator<'a> {
    changes: &'a [AttributedChange],
    window: Window,
    retry: crate::series::SeriesAccumulator<'static>,
    cpu: crate::series::SeriesAccumulator<'static>,
    uplink: crate::series::SeriesAccumulator<'static>,
    window_obs: std::collections::BTreeMap<usize, Vec<(u64, Option<Value>)>>,
}

impl<'a> CorrelationAccumulator<'a> {
    pub fn new(plan: &CorrelationPlan<'a>) -> Self {
        CorrelationAccumulator {
            changes: plan.changes,
            window: plan.window,
            retry: crate::series::SeriesAccumulator::new(&crate::series::RETRY_SPEC),
            cpu: crate::series::SeriesAccumulator::new(&crate::series::CPU_SPEC),
            uplink: crate::series::SeriesAccumulator::new(&crate::series::UPLINK_SPEED_SPEC),
            window_obs: std::collections::BTreeMap::new(),
        }
    }

    pub fn push(&mut self, extract: CorrelationSnapshotExtract) {
        self.retry.push_extracted(extract.retry);
        self.cpu.push_extracted(extract.cpu);
        self.uplink.push_extracted(extract.uplink);
        if let Some(t) = extract.collected_at_ms {
            for (idx, val) in extract.window_obs {
                self.window_obs.entry(idx).or_default().push((t, val));
            }
        }
    }

    pub fn finish(mut self) -> std::collections::BTreeMap<usize, Vec<MetricDelta>> {
        let accumulators = [&self.retry, &self.cpu, &self.uplink];
        let mut out = std::collections::BTreeMap::new();
        for (idx, ac) in self.changes.iter().enumerate() {
            if ac.change.surface != "stat_device" {
                continue;
            }
            let Some(mac) = ac.change.entity_key.as_deref() else {
                continue;
            };
            let eff_window = if let Corroboration::EventFound { occurred_at_ms, .. } =
                ac.corroboration
                && occurred_at_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS) >= self.window.start_ms
                && occurred_at_ms <= self.window.end_ms.saturating_add(CLOCK_SKEW_TOLERANCE_MS)
            {
                Window {
                    start_ms: occurred_at_ms,
                    end_ms: occurred_at_ms,
                }
            } else {
                let mut obs = self.window_obs.remove(&idx).unwrap_or_default();
                obs.sort_by_key(|(t, _)| *t);
                let last_from = obs
                    .iter()
                    .rev()
                    .find(|(_, v)| v.as_ref() == ac.change.from.as_ref())
                    .map(|(t, _)| *t);
                let first_to = last_from.and_then(|lf| {
                    obs.iter()
                        .find(|(t, v)| *t > lf && v.as_ref() == ac.change.to.as_ref())
                        .map(|(t, _)| *t)
                });
                match (last_from, first_to) {
                    (Some(s), Some(e)) if s < e => Window {
                        start_ms: s,
                        end_ms: e,
                    },
                    _ => self.window,
                }
            };
            let basis = match &ac.attribution {
                Attribution::Attributed { prediction_id } => {
                    format!(
                        "attributed to {prediction_id} — grade via `uniscope grade --id {prediction_id}`"
                    )
                }
                _ => {
                    "correlational only — no prediction claims this change, so no counterfactual exists"
                        .to_string()
                }
            };

            let mut deltas = Vec::new();
            for acc in accumulators {
                let series = acc.build(mac);
                let mut before = Vec::new();
                let mut after = Vec::new();
                for pt in &series.points {
                    if pt.in_progress != Some(false) {
                        continue;
                    }
                    let Some(val) = pt.value.filter(|v| v.is_finite()) else {
                        continue;
                    };
                    let is_before = match series.source {
                        crate::series::SourceKind::VendorBucketed => match pt.window_secs {
                            Some(w_secs) => {
                                pt.at_ms.saturating_add(w_secs.saturating_mul(1000))
                                    <= eff_window.start_ms
                            }
                            None => pt.at_ms <= eff_window.start_ms,
                        },
                        crate::series::SourceKind::SnapshotSampled => {
                            pt.at_ms <= eff_window.start_ms
                        }
                    };
                    let is_after = pt.at_ms >= eff_window.end_ms;
                    if is_before {
                        before.push(val);
                    } else if is_after {
                        after.push(val);
                    }
                }
                if before.len() < 2 || after.len() < 2 {
                    continue;
                }
                before.sort_by(f64::total_cmp);
                after.sort_by(f64::total_cmp);
                let (Some(before_median), Some(after_median)) = (
                    crate::grade::quantile(&before, 0.50),
                    crate::grade::quantile(&after, 0.50),
                ) else {
                    continue;
                };
                deltas.push(MetricDelta {
                    metric: series.metric.to_string(),
                    unit: series.unit.to_string(),
                    subject: mac.to_string(),
                    before_median,
                    before_samples: before.len(),
                    after_median,
                    after_samples: after.len(),
                    delta: after_median - before_median,
                    basis: basis.clone(),
                });
            }
            if !deltas.is_empty() {
                out.insert(idx, deltas);
            }
        }
        out
    }
}

/// Correlate each `stat_device` config change with matched before/after
/// `series` medians (`ap.tx_retry_pct`, `device.cpu_pct`, and
/// `device.uplink_speed_mbps`) across the log.
///
/// Builds each `SeriesAccumulator` once (O(S * R)). Only settled, finite points
/// strictly outside the change window are counted — vendor buckets whose end
/// crosses `window.start_ms` are excluded from `before`, and at least 2 usable
/// points are required on BOTH sides so no correlation is fabricated on sparse
/// history.
pub fn correlate_changes_with_series(
    changes: &[AttributedChange],
    history: &[crate::series::SeriesInput],
    window: Window,
) -> std::collections::BTreeMap<usize, Vec<MetricDelta>> {
    let plan = CorrelationPlan::new(changes, window);
    if !plan.has_targets() {
        return std::collections::BTreeMap::new();
    }
    let mut acc = CorrelationAccumulator::new(&plan);
    for input in history {
        acc.push(plan.extract_snapshot(input));
    }
    acc.finish()
}

/// `show_quiet` is `diff --all`. The COUNT of muted changes is always printed,
/// whether or not they are shown: the operator must be able to tell that
/// something is hidden without having to remember their own config file. That
/// count is also all the alarm this tool raises about a mute — see src/quiet.rs
/// for why a "you silenced something important" warning was cut rather than
/// built.
pub fn render_human_with(report: &AttributedDiffReport, show_quiet: bool) -> String {
    render_human_with_metrics(report, show_quiet, &std::collections::BTreeMap::new())
}

/// Human rendering with optional before/after `series` metric correlations
/// (`diff --with-metrics`).
pub fn render_human_with_metrics(
    report: &AttributedDiffReport,
    show_quiet: bool,
    correlations: &std::collections::BTreeMap<usize, Vec<MetricDelta>>,
) -> String {
    let mut out = String::new();
    // One note per subject, not one per field. Six identical "you noted" lines
    // under six changes to the same switch is how a useful annotation becomes
    // wallpaper the operator learns to skip — measured on the real console-PUT
    // report, where all 11 changes are on one switch and the un-deduped render
    // emits 11 identical notes.
    let mut context_shown: Vec<(String, String)> = Vec::new();
    // Collapse repeats against the IMMEDIATELY PRECEDING line only.
    //
    // Without collapsing, a window with 35 changes printed 34 identical
    // corroboration sentences around the one finding that mattered (Measured).
    // Collapsing per (entity, line) across the whole group is wrong the other
    // way: changes classified `vendor_silent_on_field` then render as
    // `(as above)` beneath a `corroborated by … (actor: …)` line, whose plain
    // reading attributes them to a named person. Context is one fact about a
    // device and can be stated once; corroboration is a distinct verdict per
    // change, so only adjacent repeats are folded. On that same window the
    // adjacent-only rule still folds 28 of 35.
    let mut previous_corroboration: Option<String> = None;
    let muted = report.changes.iter().filter(|c| c.quiet).count();
    let shown = report.changes.len() - muted;
    // ONE stable headline whose leading number is always the TOTAL. The first
    // version printed `shown` without `--all` and `total` with it, so the same
    // report headlined "1 config change(s)" and "3 config change(s)" depending
    // on a display flag — and an all-muted report headlined "0 config
    // change(s)" while a switch was renamed and lost an IP. A number a script
    // might parse must not change meaning with a flag, and a headline of zero
    // for eleven real changes is the overstatement-by-omission the trust budget
    // pays for.
    let quiet_note = match (muted, show_quiet) {
        (0, _) => String::new(),
        (n, false) => format!(" — {shown} shown, {n} quiet (`--all` to show)"),
        (n, true) => format!(" — all shown, {n} quiet"),
    };
    out.push_str(&format!(
        "diff {} .. {}\n{} config change(s){}\n\n",
        crate::quiet::sanitize_terminal(&report.baseline.stamp),
        crate::quiet::sanitize_terminal(&report.target.stamp),
        report.changes.len(),
        quiet_note
    ));
    for (idx, ac) in report.changes.iter().enumerate() {
        if ac.quiet && !show_quiet {
            continue;
        }
        let c = &ac.change;
        let entity = c.entity.as_deref().unwrap_or("-");
        // The loud banner is reserved for the one case that earns it: nobody
        // logged this AND we can prove we were watching. Everything else that
        // lacks a prediction gets a quiet label naming what we actually know.
        //
        // Printing "⚠ UNATTRIBUTED" on every change — including ones whose next
        // line reads "corroborated by event … (actor: X)" — invites reading a
        // change a person made as one nobody made, which is the highest-alarm
        // finding class this tool has. `attribution` and `corroboration` answer
        // different questions; if the headline contradicts the line beneath it,
        // the headline is wrong.
        let banner = match (&ac.attribution, &ac.corroboration) {
            (Attribution::Attributed { prediction_id }, _) => {
                format!(
                    "✓ ATTRIBUTED {}",
                    crate::quiet::sanitize_terminal(prediction_id)
                )
            }
            (Attribution::AttributedToDevice { event_key, .. }, _) => {
                format!("⚙ DEVICE {}", crate::quiet::sanitize_terminal(event_key))
            }
            // THE alarm: unattributed, and the admin plane is demonstrably
            // silent over a gap-free window. This is the founding scenario.
            (Attribution::Unattributed, Corroboration::NoEventInWindow) => "⚠ UNLOGGED".to_string(),
            // An event co-occurred. NOT attribution — co-occurrence is not
            // causation — so the label says what it is and the detail line
            // below carries the actor.
            (Attribution::Unattributed, Corroboration::EventFound { .. }) => {
                "· co-occurring event".to_string()
            }
            (Attribution::Unattributed, Corroboration::VendorSilentOnField { .. }) => {
                "· vendor logged nothing for this field".to_string()
            }
            // We cannot tell. Distinct from both of the above, and the reason
            // is printed on the following line.
            (Attribution::Unattributed, _) => "? coverage unproven".to_string(),
        };
        // The headline IS the subject a `[[quiet]]`/`[[context]]` rule matches,
        // character for character, so a rule can be written by copying this
        // line.
        let _ = entity;
        // Disambiguate when the display name is not unique in this report: two
        // devices that share a name would otherwise render byte-identical
        // headlines for changes on different devices.
        let ambiguous = c.entity.is_some()
            && report
                .changes
                .iter()
                .any(|o| o.change.entity == c.entity && o.change.entity_key != c.entity_key);
        let subject = crate::quiet::sanitize_terminal(&crate::quiet::change_subject(c));
        match (&c.entity_key, ambiguous) {
            (Some(k), true) => out.push_str(&format!(
                "  {banner}  {subject}  ({})\n",
                crate::quiet::sanitize_terminal(k)
            )),
            _ => out.push_str(&format!("  {banner}  {subject}\n")),
        }
        out.push_str(&format!(
            "    {} → {}\n",
            render_side(&c.from),
            render_side(&c.to),
        ));
        let corroboration_line = {
            let mut tmp = String::new();
            render_corroboration(&mut tmp, ac);
            tmp
        };
        if previous_corroboration.as_deref() == Some(corroboration_line.as_str()) {
            out.push_str("    ↳ (same as the line above)\n");
        } else {
            out.push_str(&corroboration_line);
            previous_corroboration = Some(corroboration_line.clone());
        }
        if ac.quiet {
            match &ac.quiet_why {
                Some(why) => out.push_str(&format!(
                    "    ↳ quiet by your rule: {}\n",
                    crate::quiet::sanitize_terminal(why)
                )),
                None => out.push_str("    ↳ quiet by your rule\n"),
            }
        }
        if let Some(exp) = &ac.mute_expired {
            out.push_str(&format!(
                "    ↳ your mute for this expired {} — reporting resumed (not new drift)\n",
                crate::quiet::sanitize_terminal(exp)
            ));
            // The reason belongs here most of all: at expiry the operator is being
            // asked to decide again, and needs their own note to do it.
            if let Some(why) = &ac.quiet_why {
                out.push_str(&format!(
                    "      you had muted it because: {}\n",
                    crate::quiet::sanitize_terminal(why)
                ));
            }
        }
        if let Some(ctx) = &ac.context {
            let key = (c.entity.clone().unwrap_or_default(), ctx.clone());
            if !context_shown.contains(&key) {
                out.push_str(&format!(
                    "    ↳ you noted: {}\n",
                    crate::quiet::sanitize_terminal(ctx)
                ));
                context_shown.push(key);
            }
        }
        if let Some(deltas) = correlations.get(&idx) {
            for d in deltas {
                out.push_str(&format!(
                    "    ├─ {} ({}): {:.1} -> {:.1}{} (delta {:+.1}{}; {} before vs {} after)\n",
                    d.metric,
                    crate::quiet::sanitize_terminal(&d.subject),
                    d.before_median,
                    d.after_median,
                    d.unit,
                    d.delta,
                    d.unit,
                    d.before_samples,
                    d.after_samples,
                ));
                out.push_str(&format!(
                    "    └─ {}\n",
                    crate::quiet::sanitize_terminal(&d.basis)
                ));
            }
        }
        out.push('\n');
    }
    // Only when something was actually shown: a temporal claim under an empty
    // body is a claim about nothing.
    if shown > 0 || (show_quiet && !report.changes.is_empty()) {
        out.push_str(&format!(
            "  bounded by [{} … {}] — exact timing only where an event corroborates\n",
            crate::quiet::sanitize_terminal(&report.baseline.stamp),
            crate::quiet::sanitize_terminal(&report.target.stamp)
        ));
    }
    for note in &report.surface_notes {
        out.push_str(&format!(
            "\n  note: {}\n",
            crate::quiet::sanitize_terminal(note)
        ));
    }
    out
}

fn render_side(v: &Option<Value>) -> String {
    match v {
        None => "—".to_string(),
        Some(Value::String(s)) => format!("\"{}\"", crate::quiet::sanitize_terminal(s)),
        Some(other) => crate::quiet::sanitize_terminal(&other.to_string()),
    }
}
