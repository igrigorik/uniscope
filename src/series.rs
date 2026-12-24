//! `series` — one metric over time for one subject, derived purely from the log.
//!
//! The time axis has two possible sources with DIFFERENT metrology, and mixing
//! them silently would be exactly the failure this project keeps catching:
//!
//!   * **Vendor-bucketed** (`report/hourly.ap`): the controller's own hourly
//!     aggregates. Bucket width is derived from label spacing when demonstrable;
//!     aggregation shape remains unknown. Implemented here.
//!   * **Snapshot-derived** (`stat_sta`, `stat_device`): a sequence of
//!     INSTANTANEOUS point reads at our collection cadence. Implemented without
//!     resampling, because an instantaneous read and an hourly aggregate are
//!     different measurements and only one can answer "what was it at 03:12".
//!
//! Every point therefore carries its window, artifact provenance, and physical
//! observer when the source names one; source kind is part of the series'
//! identity rather than a footnote.
//!
//! ## Two measured properties of the vendor's buckets that shape this module
//!
//! **Buckets are not immutable.** Each `collect` fetches `[now-24h, now]`, so a
//! given `(ap, hour)` is sighted many times — 1 to 28 times, median 12, over the
//! 31 snapshots spanning 2026-08-29T14:24:49Z … 2026-08-31T05:07:00Z. About half
//! of the multi-sighted buckets change value (100 of 200 at 30 snapshots, 104 of
//! 204 at 31 — the ratio is the durable claim; the counts grow with the log).
//!
//! The mechanism is accumulation, and three competing explanations were REFUTED
//! against the log rather than assumed away: 0 of 204 buckets disagree between
//! two POST-CLOSE sightings, so the controller does not re-interpolate settled
//! hours; the row keyset is identical across all 31 snapshots, so the `attrs`
//! list did not change; and all 3,100 bucket starts fall on exact hours, so this
//! is not clock skew or DST. No bucket was ever observed to decrease.
//!
//! So the first sighting of a bucket may cover minutes. This module prefers the
//! LATEST sighting, records which snapshot supplied each point, and reports how
//! much of the bucket that sighting actually saw.
//!
//! **The counters are fractional.** `wifi_tx_attempts` arrives as
//! `637247.4927234928`. A non-integer packet count means the controller is
//! interpolating or apportioning across buckets, and that derivation is not
//! declared anywhere. So the ratio below is honest about its terms being derived
//! — which is still strictly better than `radio_table_stats.tx_retries_pct`,
//! whose denominator is not in the payload at all.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::log::{Snapshot, SnapshotRef};

/// Output contract version for `series`, independent of the snapshot schema.
pub const SERIES_SCHEMA: u32 = 3;

/// Where a series' points come from. Part of the identity, not a footnote:
/// a consumer must never join a vendor-bucketed series to a snapshot-derived
/// one without deciding what that means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceKind {
    /// The controller's own aggregate over a declared window.
    VendorBucketed,
    /// OUR sample of an instantaneous value, once per snapshot.
    ///
    /// Semantically different from a bucket and not interchangeable with one.
    /// A bucketed value summarises everything that happened in its interval; a
    /// sampled value is a reading at one instant and says NOTHING about the gap
    /// to the next sample. `window_secs` therefore means the SAMPLING INTERVAL
    /// — how often we looked — not a period the value covers, and
    /// `covered_secs` is absent because a point read covers no interval.
    ///
    /// A sampled series must never be resampled into a bucketed one or joined
    /// to it: that distinction is exactly what makes "the median of 50 samples"
    /// a different claim from "the median of 50 hours".
    SnapshotSampled,
}

/// One point. Carries its window, artifact provenance, and physical observer
/// when available; vendor points may also change until their bucket closes.
#[derive(Debug, Clone, Serialize)]
pub struct Point {
    /// Point label in epoch ms: vendor bucket start or sampled observation instant.
    pub at_ms: u64,
    /// Base spacing in seconds, derived from point labels. For a vendor source
    /// this is bucket width; for a sampled source it is observation cadence and
    /// covers no interval. `None` when spacing has no whole-second common base
    /// or fewer than two points exist — one point proves no cadence.
    ///
    /// For vendor sources, spacing establishes that buckets TILE CONTIGUOUSLY.
    /// It cannot establish aggregation shape: a series of 60-minute-spaced
    /// exponentially-weighted readings is indistinguishable by spacing alone,
    /// and "a trailing average extrapolated as if rectangular" is an error
    /// class this project guards against. Spacing therefore supports no claim
    /// about window shape; the evidence that bears on shape is in the notes.
    pub window_secs: Option<u64>,
    /// How much of the bucket the SUPPLYING SNAPSHOT actually saw, from its own
    /// `collected_at_ms`. Equals `window_secs` for a settled bucket and is
    /// smaller for one whose hour had not closed — which is the difference
    /// between a measurement and a 7-minute sample wearing an hour's label.
    pub covered_secs: Option<u64>,
    /// `None` when the metric's terms were absent or unusable. Absence
    /// propagates; it is never a zero.
    pub value: Option<f64>,
    /// The raw terms behind `value`, so a reader can recompute it and see that
    /// they are fractional.
    pub numerator: Option<f64>,
    pub denominator: Option<f64>,
    /// Physical observer of the measurement when the source names one. This is
    /// distinct from artifact provenance: `client.ap_signal_dbm` is observed by
    /// an AP, while every metric is supplied by a stored snapshot. Explicit
    /// `None` for metrics whose source carries no physical observer.
    pub observer: Option<String>,
    /// WHICH snapshot supplied this point — artifact provenance. Load-bearing,
    /// because buckets change value between sightings. The stamp has second
    /// precision; the hash disambiguates multiple artifacts written in the
    /// same second without pretending hashes are chronological.
    pub from_snapshot: String,
    pub from_snapshot_integrity_hash: Option<String>,
    /// This label was reported by more than one snapshot with DIFFERENT values.
    /// An orderable latest value is used; equivalent co-temporal sightings may
    /// supply its provenance. The fact of disagreement is not hidden.
    pub revised: bool,
    /// The bucket's interval had not closed when its latest sighting was taken,
    /// so the value is a partial accumulation and NOT comparable in magnitude to
    /// its neighbours.
    ///
    /// Determined TEMPORALLY, from the supplying snapshot's `collected_at_ms`
    /// against the bucket's end. "Is it the newest bucket in the log" is not a
    /// substitute: it assumes every earlier hour was later seen closed, which
    /// fails on any collection gap wider than the 24-hour fetch window. `None`
    /// when the supplying snapshot had no clock: absence propagates rather than
    /// defaulting to "settled".
    pub in_progress: Option<bool>,
    /// Whether the supplying snapshot carried a clock at all. Separates the two
    /// reasons `in_progress` can be absent, because conflating them produced a
    /// note blaming a missing clock on snapshots that had one.
    pub supplier_had_clock: Option<bool>,
}

/// A reproducible trailing selection over point labels.
///
/// `at_ms` is an instant for sampled sources and a bucket START for vendor
/// aggregates. The same predicate applies to both; overlapping earlier buckets
/// are counted rather than silently treated as selected.
#[derive(Debug, Clone, Serialize)]
pub struct SeriesSelection {
    pub since_ms: u64,
    /// Greatest readable snapshot body clock and the inclusive upper bound.
    pub anchor_ms: u64,
    pub start_inclusive_ms: u64,
    pub anchor_snapshot_stamp: String,
    pub anchor_snapshot_integrity_hash: String,
    pub clockless_snapshots: usize,
    pub total_points: usize,
    /// Selected labels whose competing sightings had no unique temporal value.
    pub unorderable_point_labels: usize,
    /// `None` for sampled sources or when vendor bucket width is unknown.
    pub overlapping_buckets_excluded: Option<usize>,
}

impl SeriesSelection {
    pub fn trailing(
        since_ms: u64,
        anchor_ms: u64,
        anchor: &SnapshotRef,
        clockless_snapshots: usize,
    ) -> Self {
        SeriesSelection {
            since_ms,
            anchor_ms,
            start_inclusive_ms: anchor_ms.saturating_sub(since_ms),
            anchor_snapshot_stamp: anchor.stamp.clone(),
            anchor_snapshot_integrity_hash: anchor.integrity_hash.clone(),
            clockless_snapshots,
            total_points: 0,
            unorderable_point_labels: 0,
            overlapping_buckets_excluded: None,
        }
    }

    fn contains(&self, at_ms: u64) -> bool {
        (self.start_inclusive_ms..=self.anchor_ms).contains(&at_ms)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SeriesSummary {
    pub usable_points: usize,
    pub min: f64,
    pub p10: f64,
    pub q25: f64,
    pub median: f64,
    pub q75: f64,
    pub p90: f64,
    pub max: f64,
    pub iqr: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct Series {
    pub schema: u32,
    pub metric: &'static str,
    /// What the metric measures and what it does not — carried in the output
    /// so a consumer with no common sense does not have to infer it.
    pub metric_meaning: &'static str,
    pub subject: String,
    pub unit: &'static str,
    pub source: SourceKind,
    /// `None` means the full point history was requested.
    pub selection: Option<SeriesSelection>,
    /// Point labels in the requested scope (full log or `selection`) whose
    /// competing sightings had no unique temporal latest value.
    pub unorderable_point_labels: usize,
    /// Quartile summary over settled, finite (`usable_point`) readings in `points`,
    /// or `None` when `points` holds zero usable readings (rule 3: absent != 0).
    pub summary: Option<SeriesSummary>,
    pub points: Vec<Point>,
    /// Statements about the series' own completeness and source limitations.
    pub notes: Vec<String>,
}

/// What a metric reads out of one row. Three fields because a DERIVED metric
/// must expose the terms it divided — a reader has to be able to recompute the
/// value and see that the inputs are fractional. Both are `None` for a metric
/// read directly, which is not a gap: there were no terms.
#[derive(Debug, Clone, Copy, Default)]
pub struct Reading {
    pub value: Option<f64>,
    pub numerator: Option<f64>,
    pub denominator: Option<f64>,
    /// Set when the row was present but a term the metric needs was not, so the
    /// series can account for the absence instead of rendering a valueless
    /// point with no explanation.
    pub missing_term: bool,
}

/// Optional nested child-array projection inside each top-level surface row
/// (e.g. `radio_table_stats` inside `stat_device`, addressed as `<mac>:<name>`).
/// `None` reads top-level surface rows directly.
#[derive(Clone, Copy)]
pub struct NestedRows {
    pub array_field: &'static str,
    pub child_key_field: &'static str,
}

/// One row of a two-row table. Everything that differs between metrics lives
/// here; everything else — latest-sighting-wins, revision detection, bucket
/// spacing, in-progress coverage, and the absence accounting — is shared,
/// because those are correctness properties and re-deriving them per metric is
/// how one of them ends up subtly different.
pub struct MetricSpec {
    pub name: &'static str,
    pub meaning: &'static str,
    /// The response key, which is also what the reachability matrix calls it.
    pub surface: &'static str,
    /// The row field naming the subject: `ap` for an AP, `user`/`mac` for a client.
    pub subject_field: &'static str,
    /// Optional nested child array inside each surface row (`<subject>:<child_key>`).
    pub nested: Option<NestedRows>,
    /// The row field naming the physical measurement observer, when available.
    /// Kept separate from the numeric value and from snapshot provenance.
    pub observer_field: Option<&'static str>,
    pub read: fn(&Value) -> Reading,
    /// Whether rows carry their own bucket time, or the snapshot's clock is the
    /// time. Part of the metric's identity, not a detail.
    pub source: SourceKind,
    /// The row field holding the bucket start. `None` for a sampled metric,
    /// where the time is when WE looked.
    pub time_field: Option<&'static str>,
    /// Rendered directly after the value. A series of dBm printed with a `%`
    /// suffix is a wrong measurement, not a cosmetic defect.
    pub unit: &'static str,
    /// Metric-specific caveats, always emitted. The shared machinery adds the
    /// corpus-dependent ones.
    pub standing_notes: &'static [&'static str],
    /// How to describe a row that was present but missing a term this metric
    /// needs. `{n}` is substituted with the count. Metric-specific because the
    /// REMEDY differs: a missing denominator is an attrs-list problem, a missing
    /// signal may just be a wired client.
    pub missing_term_note: &'static str,
    /// What a subject with no rows would be mis-rendered as, named in the
    /// unparsable-row note so the reader knows what silence would have looked
    /// like.
    pub empty_subject_reads_as: &'static str,
}

/// The AP retry share. Both of its terms are present in the payload and its
/// window is demonstrable.
///
/// Deliberately NOT `radio_table_stats.tx_retries_pct`: that field reconstructs
/// from neither candidate denominator, so its base and window are not in the
/// payload and rule 5 forbids a verdict on it. The counts depend on the match
/// tolerance and the corpus, so the durable form of the claim is the ratio:
/// **most radio-snapshots match neither candidate at any tolerance tried**, and
/// the clearest single case (50,709 packets / 558 retries reported as 2.1% where
/// both candidates give 1.1%) is off by a factor of two.
pub const METRIC_RETRY_PCT: &str = "ap.tx_retry_pct";

const RETRY_MEANING: &str = concat!(
    "share of the AP's transmit attempts that were retries, over the bucket, ",
    "from the controller's own aggregate: tx_retries / wifi_tx_attempts. It is a ",
    "TRANSMIT-side AP-vantage figure — it says nothing about any individual ",
    "client, and nothing about why the retries happened. Whether both terms were ",
    "actually present is reported per series in the notes, NOT asserted here: ",
    "the denominator is requested by collect's attrs list rather than guaranteed ",
    "by the endpoint, and this project's own committed capture of it carries the ",
    "numerator alone. That tx_retries is counted over wifi_tx_attempts is ",
    "REASONED, not documented by the vendor: retries never exceed attempts in ",
    "3,100 observed rows and the vendor buckets the two counters together over ",
    "identical partitions elsewhere, but the base is undeclared and an ",
    "\"attempt\" is measurably not a frame"
);

/// The client-vantage metric: "was that client at −80 dBm all afternoon, or
/// only when the microwave ran?" `stat/report/hourly.user` carries a
/// per-client time axis directly, so this does not have to be reconstructed
/// from successive `stat/sta` point reads.
pub const METRIC_CLIENT_SIGNAL: &str = "client.signal_dbm";

const SIGNAL_MEANING: &str = concat!(
    "the AP's received signal strength for this client, in dBm, aggregated over ",
    "the bucket by the controller. FOUR things it is not. (1) It is an UPLINK ",
    "measurement — the AP hearing the client — standing in for a downlink ",
    "decision. What a client uses to decide whether to roam is its own view of ",
    "the AP, and that number is not in this API at all; the asymmetry is not ",
    "noise, it is the sticky-client mechanism. (2) It is a mean of a ",
    "LOGARITHMIC unit: the values are fractional, so the controller averaged ",
    "dBm rather than power. For a bimodal hour — half at −60 dBm, half at −80 — ",
    "that reads −70 where the mean power is −63, seven dB apart, and which one ",
    "the controller computes is undeclared. A steady hour and a swinging hour ",
    "can therefore share a value. (3) It is NOT attributed to an AP: this ",
    "surface carries no `ap` field and exactly one row per client-hour ",
    "(measured: 1,982 rows, 1,982 distinct pairs), so a client that roamed ",
    "during the bucket has its receivers averaged together. (4) It is not a ",
    "coverage verdict — a low value is consistent with distance, an obstruction, ",
    "a client that transmits at low power to save battery, and an AP whose own ",
    "receive chain differs from its neighbours'"
);

/// Build the client-signal series for one client from the whole log.
pub fn client_signal(refs: &[SnapshotRef], snapshots: &[Snapshot], client_mac: &str) -> Series {
    build(refs, snapshots, client_mac, &SIGNAL_SPEC)
}

fn signal_reading(row: &Value) -> Reading {
    let value = row.get("signal").and_then(Value::as_f64);
    Reading {
        value,
        numerator: None,
        denominator: None,
        missing_term: value.is_none(),
    }
}

pub const SIGNAL_SPEC: MetricSpec = MetricSpec {
    name: METRIC_CLIENT_SIGNAL,
    meaning: SIGNAL_MEANING,
    surface: "report_hourly_user",
    subject_field: "user",
    nested: None,
    observer_field: None,
    source: SourceKind::VendorBucketed,
    time_field: Some("time"),
    unit: " dBm",
    // A direct reading has no terms; `None` does not imply a missing ratio.
    read: signal_reading,
    standing_notes: &[concat!(
        "values are FRACTIONAL (e.g. −70.164 dBm), so each is the controller's average over ",
        "the bucket and not a reading. Averaging dBm averages a logarithm: it is dominated by ",
        "the client's worst moments relative to a power average, and the vendor does not say ",
        "which it computes. Treat a difference of a few dB between buckets as being within the ",
        "aggregation's own ambiguity"
    )],
    missing_term_note: concat!(
        "{n} row-sighting(s) for this client carried no `signal`. The obvious reading is \"a ",
        "wired client has no RSSI\", and that is NOT safe: live captures show a single client ",
        "with both signal-bearing and signal-less hours, so the field's absence is not a ",
        "synonym for the link type. Absence propagates as absence"
    ),
    empty_subject_reads_as: "this client has no data",
};

/// What a series actually needs from a snapshot. Four fields, not a `Snapshot`.
///
/// Decoupled so a measurement RULE can build a series from whatever it holds
/// without fabricating a `Snapshot` around it (I27). It is also the honest
/// interface: these four are the entire dependency, and a type that demanded
/// more would be claiming to use more.
#[derive(Clone, Copy)]
pub struct SeriesInput<'a> {
    /// Names the artifact provenance — WHICH snapshot supplied a point.
    /// Load-bearing: buckets change value between sightings, and the set of
    /// these across a series is its corpus.
    pub stamp: &'a str,
    /// Present for stored artifacts; synthetic/rule inputs may have no file.
    pub integrity_hash: Option<&'a str>,
    pub collected_at_ms: Option<u64>,
    pub responses: &'a serde_json::Map<String, Value>,
    /// Consulted only to distinguish "the fetch failed" from "the surface was
    /// never planned". Read the recorded reason; do not narrate a cause (I9).
    pub fetches: &'a [crate::log::FetchRecord],
}

impl<'a> SeriesInput<'a> {
    /// Adapter for callers that do hold a `Snapshot` and its ref.
    pub fn of(r: &'a SnapshotRef, snap: &'a Snapshot) -> Self {
        SeriesInput {
            stamp: &r.stamp,
            integrity_hash: Some(&r.integrity_hash),
            collected_at_ms: snap.collected_at_ms,
            responses: &snap.responses,
            fetches: &snap.fetches,
        }
    }
}

/// The client's last negotiated PHY rate, sampled once per snapshot.
///
/// NOT throughput, and not a capability. It is the rate of the most recent frame
/// the AP exchanged with this client, which is why the DISTRIBUTION is the
/// measurement and any single sample is close to meaningless: measured on a real
/// corpus, only 11 of 77 clients held their rate within 1.5x across 53 samples,
/// and swings of 136x (6,000 to 816,700 kbps) occur on ordinary phones that are
/// simply idle at the moment of the read.
///
/// Multiplying one sample by 24 hours of bytes to rank clients by "airtime
/// tax" produces a compelling table that is an artifact of which minute the
/// snapshot was taken. That is why this metric exists as a series and not
/// as a number.
pub const METRIC_CLIENT_RATE: &str = "client.rx_rate_kbps";

const RATE_MEANING: &str = concat!(
    "the last negotiated PHY rate the AP recorded for this client, in kbps, ",
    "sampled once per snapshot. It is NOT throughput, NOT a capability, and NOT ",
    "an average: it is one instant, and the same client can read 1 Mbps and 800 ",
    "Mbps minutes apart depending on whether it happened to be moving data. ",
    "Read the DISTRIBUTION, never a point. A rate concentrated low across many ",
    "samples is a real property of the client; a rate that swings is a client ",
    "that idles. A low rate is also NOT a coverage finding on its own \u{2014} power ",
    "saving, cheap radios and deliberate robustness all produce one, so check ",
    "whether rate and signal actually move together before concluding anything ",
    "about range"
);

pub fn client_rate(refs: &[SnapshotRef], snapshots: &[Snapshot], mac: &str) -> Series {
    build(refs, snapshots, mac, &RATE_SPEC)
}

pub const RATE_SPEC: MetricSpec = MetricSpec {
    name: METRIC_CLIENT_RATE,
    meaning: RATE_MEANING,
    surface: "stat_sta",
    subject_field: "mac",
    nested: None,
    observer_field: None,
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: " kbps",
    read: |row| {
        let value = row.get("rx_rate").and_then(Value::as_f64);
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE at the instant of a snapshot, not an average over the ",
        "interval to the next one. The gap between samples is unobserved: a client that ran ",
        "at a different rate for an hour between two reads leaves no trace here"
    )],
    missing_term_note: concat!(
        "{n} sample(s) for this subject carried no `rx_rate`. A wired client has none, and so ",
        "does a wireless client the controller has not exchanged a rated frame with recently \u{2014} ",
        "these are different facts and the field does not distinguish them"
    ),
    empty_subject_reads_as: "this client has no rate history",
};

/// AP-side signal for one client at the instant of each snapshot.
///
/// Unlike `client.signal_dbm`, this source names the associated AP and therefore
/// supports a per-observer historical comparison. It still cannot answer the
/// sticky-client question: observations on different APs occurred at different
/// times and potentially different positions, and all are uplink measurements.
pub const METRIC_CLIENT_AP_SIGNAL: &str = "client.ap_signal_dbm";

const AP_SIGNAL_MEANING: &str = concat!(
    "the signal strength one associated AP heard from this client at the instant ",
    "of a snapshot, in dBm. `observer` is that AP's MAC; `from_snapshot` is the ",
    "artifact that supplied the point. It is an UPLINK sample, covers no span, ",
    "and says nothing about what the client heard. Points from different APs ",
    "were taken at different times and potentially different positions, so a ",
    "stronger historical observer is not proof that AP was simultaneously ",
    "available or that the client should have roamed"
);

pub const AP_SIGNAL_SPEC: MetricSpec = MetricSpec {
    name: METRIC_CLIENT_AP_SIGNAL,
    meaning: AP_SIGNAL_MEANING,
    surface: "stat_sta",
    subject_field: "mac",
    nested: None,
    observer_field: Some("ap_mac"),
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: " dBm",
    read: signal_reading,
    standing_notes: &[
        "each point is ONE AP-SIDE UPLINK SAMPLE. A comparison across observers is historical, \
         not simultaneous; motion and client-side downlink signal are unobserved",
    ],
    missing_term_note: concat!(
        "{n} sample(s) for this client carried no `signal`; absence is not 0 dBm and supplies no ",
        "value to an observer comparison"
    ),
    empty_subject_reads_as: "this client has no AP-attributed signal history",
};

/// A device's CPU load, sampled once per snapshot.
pub const METRIC_DEVICE_CPU: &str = "device.cpu_pct";

const CPU_MEANING: &str = concat!(
    "the device's CPU utilisation percentage as the controller reported it at ",
    "the instant of a snapshot. Sampled, not averaged: measured on a real ",
    "corpus a gateway ranged 2.9% to 38.2% across 53 samples, so a single read ",
    "supports no claim about sustained load. It is also NOT comparable across ",
    "device classes \u{2014} a switch idling at 57% and an access point at 57% are not ",
    "in the same condition, and this metric knows nothing about which is which"
);

pub fn device_cpu(refs: &[SnapshotRef], snapshots: &[Snapshot], mac: &str) -> Series {
    build(refs, snapshots, mac, &CPU_SPEC)
}

pub const CPU_SPEC: MetricSpec = MetricSpec {
    name: METRIC_DEVICE_CPU,
    meaning: CPU_MEANING,
    surface: "stat_device",
    subject_field: "mac",
    nested: None,
    observer_field: None,
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: "%",
    read: |row| {
        // The vendor ships this as a STRING inside a nested object, and a
        // string that fails to parse is absent rather than zero.
        let value = row
            .get("system-stats")
            .and_then(|o| o.get("cpu"))
            .and_then(|v| match v {
                Value::String(t) => t.parse::<f64>().ok(),
                other => other.as_f64(),
            })
            .filter(|v| v.is_finite());
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE. Load between samples is unobserved, so a spike shorter ",
        "than the collection interval is invisible here and its absence is not evidence it ",
        "did not happen"
    )],
    missing_term_note: "{n} sample(s) carried no parseable `system-stats.cpu` for this device",
    empty_subject_reads_as: "this device has no CPU history",
};

/// A wired device's negotiated uplink speed, sampled once per snapshot.
pub const METRIC_DEVICE_UPLINK_SPEED: &str = "device.uplink_speed_mbps";

const UPLINK_SPEED_MEANING: &str = concat!(
    "the device's negotiated wired uplink speed (`uplink.speed`), in Mbps, sampled once per ",
    "snapshot when `uplink.type == \"wire\"`, `uplink.up == true`, and `uplink.speed > 0`. ",
    "Instantaneous: a brief link flap between snapshots leaves no trace here. Wireless-uplink ",
    "devices (mesh children) and down wired links (which report placeholder 0 or 10 Mbps) ",
    "legitimately yield absent points rather than zero"
);

pub fn device_uplink_speed(refs: &[SnapshotRef], snapshots: &[Snapshot], mac: &str) -> Series {
    build(refs, snapshots, mac, &UPLINK_SPEED_SPEC)
}

pub const UPLINK_SPEED_SPEC: MetricSpec = MetricSpec {
    name: METRIC_DEVICE_UPLINK_SPEED,
    meaning: UPLINK_SPEED_MEANING,
    surface: "stat_device",
    subject_field: "mac",
    nested: None,
    observer_field: None,
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: " Mbps",
    read: |row| {
        let uplink = row.get("uplink");
        let is_wire = uplink.and_then(|u| u.get("type")).and_then(Value::as_str) == Some("wire");
        let is_up = uplink.and_then(|u| u.get("up")).and_then(Value::as_bool) == Some(true);
        let value = if is_wire && is_up {
            uplink
                .and_then(|u| u.get("speed"))
                .and_then(Value::as_f64)
                .filter(|v| v.is_finite() && *v > 0.0)
        } else {
            None
        };
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE of `uplink.speed` when `uplink.type == \"wire\"`, ",
        "`uplink.up == true`, and `uplink.speed > 0`. Wireless-uplink devices and down/zero-speed ",
        "links yield absent values by design; short renegotiations between snapshots are unobserved"
    )],
    missing_term_note: concat!(
        "{n} sample(s) carried no active wired `uplink.speed` for this device (wireless uplink, ",
        "link down / `uplink.up != true`, zero speed, or an absent/unparseable `uplink.speed` field)"
    ),
    empty_subject_reads_as: "this device has no wired uplink speed history",
};

/// A wireless client's AP-reported TX retry percentage, sampled once per snapshot.
pub const METRIC_CLIENT_TX_RETRY: &str = "client.tx_retry_pct";

const CLIENT_TX_RETRY_MEANING: &str = concat!(
    "the AP-reported transmit retry percentage (`wifi_tx_retries_percentage`) for a wireless ",
    "client at the instant of a snapshot, from `stat_sta`. Wired clients (`is_wired == true`) ",
    "legitimately yield absent points rather than zero. Instantaneous: each point reflects the ",
    "controller's undocumented trailing retry percentage at one snapshot instant and covers no ",
    "declared interval. Because it is read from live `stat_sta` rather than `report/hourly.*`, ",
    "it remains available on controllers where hourly report tables return zero rows"
);

pub fn client_tx_retry(refs: &[SnapshotRef], snapshots: &[Snapshot], mac: &str) -> Series {
    build(refs, snapshots, mac, &CLIENT_TX_RETRY_SPEC)
}

pub const CLIENT_TX_RETRY_SPEC: MetricSpec = MetricSpec {
    name: METRIC_CLIENT_TX_RETRY,
    meaning: CLIENT_TX_RETRY_MEANING,
    surface: "stat_sta",
    subject_field: "mac",
    nested: None,
    observer_field: Some("ap_mac"),
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: "%",
    read: |row| {
        let is_wired = row.get("is_wired").and_then(Value::as_bool) == Some(true);
        let value = if is_wired {
            None
        } else {
            row.get("wifi_tx_retries_percentage")
                .and_then(|v| match v {
                    Value::String(t) => t.parse::<f64>().ok(),
                    other => other.as_f64(),
                })
                .filter(|v| v.is_finite())
        };
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE of `stat_sta.wifi_tx_retries_percentage` on a non-wired client. ",
        "The vendor does not declare the averaging window behind this percentage, wired clients ",
        "yield absent values by design, and activity between snapshots is unobserved"
    )],
    missing_term_note: concat!(
        "{n} sample(s) carried no finite wireless `wifi_tx_retries_percentage` for this client ",
        "(wired client, idle/unreported frame stats, or an absent/non-finite value)"
    ),
    empty_subject_reads_as: "this client has no wireless TX retry history",
};

fn health_field<'v>(row: &'v Value, key: &str) -> Option<&'v Value> {
    row.get(key)
        .filter(|v| !v.is_null())
        .or_else(|| row.get("extra").and_then(|e| e.get(key)))
}

/// The controller gateway's WAN/WWW latency probe reading, sampled once per snapshot.
pub const METRIC_WAN_LATENCY: &str = "wan.latency_ms";

const WAN_LATENCY_MEANING: &str = concat!(
    "the controller gateway's instantaneous external echo/probe latency (`www.latency`) in ",
    "milliseconds from `stat_health`, sampled once per snapshot. Reads ONLY `subsystem == ",
    "\"www\"` (`latency`, with top-level or `extra` fallback) so every point is an instantaneous ",
    "gateway probe matching `SourceKind::SnapshotSampled`; the 86,400-second ",
    "`uptime_stats.WAN.latency_average` rolling aggregate is intentionally excluded here and ",
    "viewed via `inspect wan`. Vantage is the gateway's own external probes, NOT an end-to-end ",
    "client internet path; other subsystems (`wan`, `wlan`, `lan`, `vpn`) legitimately yield ",
    "absent points"
);

pub fn wan_latency(refs: &[SnapshotRef], snapshots: &[Snapshot], subsystem: &str) -> Series {
    build(refs, snapshots, subsystem, &WAN_LATENCY_SPEC)
}

pub const WAN_LATENCY_SPEC: MetricSpec = MetricSpec {
    name: METRIC_WAN_LATENCY,
    meaning: WAN_LATENCY_MEANING,
    surface: "stat_health",
    subject_field: "subsystem",
    nested: None,
    observer_field: None,
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: " ms",
    read: |row| {
        let sub = health_field(row, "subsystem").and_then(Value::as_str);
        let parse_finite = |v: &Value| match v {
            Value::String(t) => t.parse::<f64>().ok(),
            other => other.as_f64(),
        };
        let value = match sub {
            Some("www") => health_field(row, "latency")
                .and_then(parse_finite)
                .filter(|v| v.is_finite()),
            _ => None,
        };
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE from `stat_health` (`www.latency` only; the 86,400-second ",
        "`uptime_stats.WAN.latency_average` aggregate is viewed via `inspect wan`). This reflects ",
        "the gateway's own echo monitors, not end-to-end client application latency, and spikes ",
        "between snapshots are unobserved"
    )],
    missing_term_note: concat!(
        "{n} sample(s) for this `stat_health` subsystem carried no finite `www.latency` field ",
        "(non-`www` subsystems legitimately yield absent points; `uptime_stats.WAN.latency_average` ",
        "is an 86,400s aggregate viewed via `inspect wan`)"
    ),
    empty_subject_reads_as: "this subsystem has no WAN latency history",
};

/// Per-radio transmit retry percentage from `stat_device.radio_table_stats[]`,
/// sampled once per snapshot and addressed as `<mac>:<radio_name>`.
pub const METRIC_RADIO_TX_RETRY: &str = "radio.tx_retry_pct";

const RADIO_TX_RETRY_MEANING: &str = concat!(
    "the per-radio transmit retry percentage (`radio_table_stats[].tx_retries_pct`), ",
    "sampled once per snapshot. Addressed as `<mac>:<radio_name>` (e.g. ",
    "`aa:bb:cc:dd:ee:01:wifi0`), matching `radio_table[<radio_name>]` claim paths. ",
    "Instantaneous sample of an undocumented vendor trailing average (`Window::Unknown`): ",
    "it cannot separate co-channel contention, hidden nodes, non-Wi-Fi interference, ",
    "or a single weak/power-saving client. Remains available on UniFi Network 11.x ",
    "where `report/hourly.ap` (`ap.tx_retry_pct`) returns zero rows"
);

pub fn radio_tx_retry(refs: &[SnapshotRef], snapshots: &[Snapshot], radio_subject: &str) -> Series {
    build(refs, snapshots, radio_subject, &RADIO_TX_RETRY_SPEC)
}

fn parse_finite_number(v: &Value) -> Option<f64> {
    match v {
        Value::String(t) => t.parse::<f64>().ok(),
        other => other.as_f64(),
    }
    .filter(|v| v.is_finite())
}

pub const RADIO_TX_RETRY_SPEC: MetricSpec = MetricSpec {
    name: METRIC_RADIO_TX_RETRY,
    meaning: RADIO_TX_RETRY_MEANING,
    surface: "stat_device",
    subject_field: "mac",
    nested: Some(NestedRows {
        array_field: "radio_table_stats",
        child_key_field: "name",
    }),
    observer_field: None,
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: "%",
    read: |row| {
        let value = row.get("tx_retries_pct").and_then(parse_finite_number);
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE of `stat_device.radio_table_stats[].tx_retries_pct`. ",
        "The controller does not declare the averaging window or denominator behind this ",
        "percentage, and activity between snapshots is unobserved"
    )],
    missing_term_note: "{n} sample(s) carried no finite `tx_retries_pct` for this radio",
    empty_subject_reads_as: "this radio has no TX retry history",
};

/// Non-self channel airtime (`cu_total - cu_self_rx - cu_self_tx`) per radio
/// from `stat_device.radio_table_stats[]`, sampled once per snapshot.
pub const METRIC_RADIO_AIRTIME_NOT_SELF: &str = "radio.airtime_not_self_pct";

const RADIO_AIRTIME_NOT_SELF_MEANING: &str = concat!(
    "non-self channel airtime (`cu_total - cu_self_rx - cu_self_tx` from ",
    "`radio_table_stats[]`), sampled once per snapshot. Addressed as ",
    "`<mac>:<radio_name>`. Instantaneous sample of undocumented vendor trailing ",
    "averages (`Window::Unknown`): includes co-channel own-site APs as well as ",
    "external Wi-Fi, and CCA thresholds (~-82 dBm Wi-Fi preamble vs ~-62 dBm ",
    "energy detect) under-count non-Wi-Fi interference. Negative rounding ",
    "residuals (`< 0%`, I6a) propagate as absent rather than clamping to 0%. ",
    "Remains available on UniFi Network 11.x where `report/hourly.ap` returns zero rows"
);

pub fn radio_airtime_not_self(
    refs: &[SnapshotRef],
    snapshots: &[Snapshot],
    radio_subject: &str,
) -> Series {
    build(refs, snapshots, radio_subject, &RADIO_AIRTIME_NOT_SELF_SPEC)
}

pub const RADIO_AIRTIME_NOT_SELF_SPEC: MetricSpec = MetricSpec {
    name: METRIC_RADIO_AIRTIME_NOT_SELF,
    meaning: RADIO_AIRTIME_NOT_SELF_MEANING,
    surface: "stat_device",
    subject_field: "mac",
    nested: Some(NestedRows {
        array_field: "radio_table_stats",
        child_key_field: "name",
    }),
    observer_field: None,
    source: SourceKind::SnapshotSampled,
    time_field: None,
    unit: "%",
    read: |row| {
        let total = row.get("cu_total").and_then(parse_finite_number);
        let rx = row.get("cu_self_rx").and_then(parse_finite_number);
        let tx = row.get("cu_self_tx").and_then(parse_finite_number);
        // I6a: three independently rounded integer percents can subtract
        // negative; yield `None` rather than clamping to 0%.
        let value = match (total, rx, tx) {
            (Some(t), Some(r), Some(x)) if t - r - x >= 0.0 => Some(t - r - x),
            _ => None,
        };
        Reading {
            value,
            numerator: None,
            denominator: None,
            missing_term: value.is_none(),
        }
    },
    standing_notes: &[concat!(
        "each point is ONE SAMPLE of `cu_total - cu_self_rx - cu_self_tx` from ",
        "`stat_device.radio_table_stats[]`. Window is undocumented; negative rounding ",
        "residuals (`< 0%`, I6a) yield absent values rather than clamping to 0%"
    )],
    missing_term_note: concat!(
        "{n} sample(s) for this radio lacked a finite `cu_total`, `cu_self_rx`, or ",
        "`cu_self_tx` (or rounded negative under I6a, withheld rather than clamped to 0%)"
    ),
    empty_subject_reads_as: "this radio has no non-self airtime history",
};

/// Build the retry series for one AP from the whole log.
///
/// `snapshots` must stay paired with the refs that name them. Input order is
/// not chronology: recorded body clocks resolve a unique latest sighting, and
/// an unorderable competition is omitted explicitly. Pure: no ambient clock or network.
pub fn retry_pct(refs: &[SnapshotRef], snapshots: &[Snapshot], ap_mac: &str) -> Series {
    build(refs, snapshots, ap_mac, &RETRY_SPEC)
}

pub const RETRY_SPEC: MetricSpec = MetricSpec {
    name: METRIC_RETRY_PCT,
    meaning: RETRY_MEANING,
    surface: "report_hourly_ap",
    subject_field: "ap",
    nested: None,
    observer_field: None,
    source: SourceKind::VendorBucketed,
    time_field: Some("time"),
    unit: "%",
    read: |row| {
        let numerator = row.get("tx_retries").and_then(Value::as_f64);
        let denominator = row.get("wifi_tx_attempts").and_then(Value::as_f64);
        Reading {
            // A zero denominator is not a zero rate — it is an hour with no
            // transmit attempts, and a ratio over it does not exist.
            value: match (numerator, denominator) {
                (Some(n), Some(d)) if d > 0.0 => Some(100.0 * n / d),
                _ => None,
            },
            numerator,
            denominator,
            // `missing_term_note` specifically describes rows that carried
            // `tx_retries` without `wifi_tx_attempts`; rows missing both terms
            // or missing only the numerator are accounted separately below.
            missing_term: numerator.is_some() && denominator.is_none(),
        }
    },
    standing_notes: &[concat!(
        "the vendor's counters are FRACTIONAL (e.g. 637247.4927 attempts), so both terms ",
        "are interpolated or apportioned by the controller and that derivation is not ",
        "declared anywhere. The ratio is well-defined; its inputs are derived"
    )],
    missing_term_note: concat!(
        "{n} row-sighting(s) carried tx_retries but NO wifi_tx_attempts, so no ratio exists ",
        "for them. The denominator is requested by `collect`'s attrs list, not guaranteed by ",
        "the endpoint: a capture taken under a different attrs list has the numerator only"
    ),
    empty_subject_reads_as: "this AP has no data",
};

fn build(refs: &[SnapshotRef], snapshots: &[Snapshot], subject: &str, spec: &MetricSpec) -> Series {
    let inputs: Vec<SeriesInput> = refs
        .iter()
        .zip(snapshots.iter())
        .map(|(r, s)| SeriesInput::of(r, s))
        .collect();
    build_from(&inputs, subject, spec)
}

#[derive(Clone, Copy, Default)]
struct SurfaceCounts {
    no_surface: usize,
    empty_surface: usize,
    fetch_failed: usize,
}

impl SurfaceCounts {
    fn add(&mut self, other: SurfaceCounts) {
        self.no_surface += other.no_surface;
        self.empty_surface += other.empty_surface;
        self.fetch_failed += other.fetch_failed;
    }
}

fn reading_differs(
    a_reading: &Reading,
    a_observer: Option<u32>,
    b_reading: &Reading,
    b_observer: Option<u32>,
) -> bool {
    (
        a_reading.value.map(f64::to_bits),
        a_reading.numerator.map(f64::to_bits),
        a_reading.denominator.map(f64::to_bits),
    ) != (
        b_reading.value.map(f64::to_bits),
        b_reading.numerator.map(f64::to_bits),
        b_reading.denominator.map(f64::to_bits),
    ) || a_observer != b_observer
}

struct SnapProvenance {
    stamp: String,
    integrity_hash: Option<String>,
    collected_at_ms: Option<u64>,
}

/// Compact owned extraction of one snapshot's contribution to one
/// [`MetricSpec`]. Produced on parallel streaming worker threads so the full
/// `Snapshot` can be dropped before returning to [`SeriesAccumulator`].
pub struct SnapshotMetricRows {
    stamp: String,
    integrity_hash: Option<String>,
    collected_at_ms: Option<u64>,
    surface: SurfaceCounts,
    rows: Vec<ExtractedMetricRow>,
    other_subjects: Vec<String>,
}

struct ExtractedMetricRow {
    subject: String,
    at_ms: Option<u64>,
    reading: Reading,
    observer: Option<String>,
}

/// Extract one snapshot's rows for `spec` into a compact owned batch, storing
/// readings only for subjects accepted by `keep_subject` while still recording
/// every observed subject ID for discovery and refusal diagnostics.
pub fn extract_metric_rows_filtered(
    input: &SeriesInput<'_>,
    spec: &MetricSpec,
    keep_subject: impl Fn(&str) -> bool,
) -> SnapshotMetricRows {
    let mut surface = SurfaceCounts::default();
    let mut rows = Vec::new();
    let mut other_subjects = Vec::new();
    if let Some(raw_rows) = surface_rows(input, spec.surface, &mut surface) {
        for_each_spec_row(raw_rows, spec, |subject, row| {
            if !keep_subject(&subject) {
                other_subjects.push(subject);
                return;
            }
            let at_ms = match spec.time_field {
                Some(f) => row.get(f).and_then(Value::as_u64),
                None => input.collected_at_ms,
            };
            let reading = if at_ms.is_some() {
                (spec.read)(row)
            } else {
                Reading::default()
            };
            let observer = if at_ms.is_some() {
                spec.observer_field.and_then(|field| {
                    row.get(field)
                        .and_then(Value::as_str)
                        .filter(|v| !v.trim().is_empty())
                        .map(str::to_string)
                })
            } else {
                None
            };
            rows.push(ExtractedMetricRow {
                subject,
                at_ms,
                reading,
                observer,
            });
        });
    }
    SnapshotMetricRows {
        stamp: input.stamp.to_string(),
        integrity_hash: input.integrity_hash.map(str::to_string),
        collected_at_ms: input.collected_at_ms,
        surface,
        rows,
        other_subjects,
    }
}

/// Extract every subject's rows for `spec` from one snapshot.
pub fn extract_metric_rows(input: &SeriesInput<'_>, spec: &MetricSpec) -> SnapshotMetricRows {
    extract_metric_rows_filtered(input, spec, |_| true)
}

/// O(1) incremental fold of all sightings sharing one `(subject, at_ms)` label.
///
/// Replaces retaining `Vec<Sighting>` across 24+ vendor re-sightings while
/// preserving exact order-independent revision detection, clockless ambiguity,
/// co-temporal conflict rejection, and deterministic provenance tie-breaking.
struct SightingFold {
    count: usize,
    any_clockless: bool,
    revised: bool,
    first_reading: Reading,
    first_observer: Option<u32>,
    best_clock: Option<u64>,
    best_conflict: bool,
    best_snap_id: u32,
    best_reading: Reading,
    best_observer: Option<u32>,
}

impl SightingFold {
    fn first(
        snap_id: u32,
        collected_at_ms: Option<u64>,
        reading: Reading,
        observer: Option<u32>,
    ) -> Self {
        SightingFold {
            count: 1,
            any_clockless: collected_at_ms.is_none(),
            revised: false,
            first_reading: reading,
            first_observer: observer,
            best_clock: collected_at_ms,
            best_conflict: false,
            best_snap_id: snap_id,
            best_reading: reading,
            best_observer: observer,
        }
    }

    fn push(
        &mut self,
        snap_id: u32,
        collected_at_ms: Option<u64>,
        reading: Reading,
        observer: Option<u32>,
        snaps: &[SnapProvenance],
    ) {
        self.count += 1;
        if collected_at_ms.is_none() {
            self.any_clockless = true;
        }
        if reading_differs(&reading, observer, &self.first_reading, self.first_observer) {
            self.revised = true;
        }
        if self.any_clockless {
            return;
        }
        let (Some(clk), Some(best_clk)) = (collected_at_ms, self.best_clock) else {
            return;
        };
        match clk.cmp(&best_clk) {
            std::cmp::Ordering::Greater => {
                self.best_clock = Some(clk);
                self.best_conflict = false;
                self.best_snap_id = snap_id;
                self.best_reading = reading;
                self.best_observer = observer;
            }
            std::cmp::Ordering::Equal => {
                if reading_differs(&reading, observer, &self.best_reading, self.best_observer) {
                    self.best_conflict = true;
                } else if !self.best_conflict {
                    let cur = &snaps[snap_id as usize];
                    let best = &snaps[self.best_snap_id as usize];
                    if (&cur.stamp, &cur.integrity_hash) > (&best.stamp, &best.integrity_hash) {
                        self.best_snap_id = snap_id;
                        self.best_reading = reading;
                        self.best_observer = observer;
                    }
                }
            }
            std::cmp::Ordering::Less => {}
        }
    }

    fn resolve_latest(&self) -> Option<(u32, Reading, Option<u32>)> {
        if self.count == 1 {
            Some((self.best_snap_id, self.best_reading, self.best_observer))
        } else if self.any_clockless || self.best_conflict {
            None
        } else {
            Some((self.best_snap_id, self.best_reading, self.best_observer))
        }
    }
}

#[derive(Default)]
struct SubjectAccum {
    sightings: BTreeMap<u64, SightingFold>,
    has_clocked_row: bool,
    unparsable_rows: usize,
    term_absent: usize,
    numerator_absent: usize,
    both_terms_absent: usize,
    zero_denominator: usize,
    negative_denominator: usize,
    observer_absent: usize,
}

/// Streaming owned accumulator for one [`MetricSpec`] across an arbitrarily
/// long snapshot log without retaining parsed `Snapshot` JSON trees.
pub struct SeriesAccumulator<'s> {
    spec: &'s MetricSpec,
    snaps: Vec<SnapProvenance>,
    observer_to_id: std::collections::HashMap<String, u32>,
    observers: Vec<String>,
    by_subject: BTreeMap<String, SubjectAccum>,
    known_subjects: std::collections::BTreeSet<String>,
    surface: SurfaceCounts,
}

impl<'s> SeriesAccumulator<'s> {
    pub fn new(spec: &'s MetricSpec) -> Self {
        SeriesAccumulator {
            spec,
            snaps: Vec::new(),
            observer_to_id: std::collections::HashMap::new(),
            observers: Vec::new(),
            by_subject: BTreeMap::new(),
            known_subjects: std::collections::BTreeSet::new(),
            surface: SurfaceCounts::default(),
        }
    }

    fn intern_observer(&mut self, obs: Option<String>) -> Option<u32> {
        let obs = obs?;
        if let Some(&id) = self.observer_to_id.get(&obs) {
            return Some(id);
        }
        let id = u32::try_from(self.observers.len()).expect("observer count fits u32");
        self.observers.push(obs.clone());
        self.observer_to_id.insert(obs, id);
        Some(id)
    }

    /// Absorb one snapshot's pre-extracted rows (typically produced on a
    /// parallel worker thread via [`extract_metric_rows`]).
    pub fn push_extracted(&mut self, batch: SnapshotMetricRows) {
        self.surface.add(batch.surface);
        for subject in batch.other_subjects {
            self.known_subjects.insert(subject);
        }
        if batch.rows.is_empty() {
            return;
        }
        let snap_id = u32::try_from(self.snaps.len()).expect("snapshot count fits u32");
        let collected_at_ms = batch.collected_at_ms;
        self.snaps.push(SnapProvenance {
            stamp: batch.stamp,
            integrity_hash: batch.integrity_hash,
            collected_at_ms,
        });
        for row in batch.rows {
            let observer_id = self.intern_observer(row.observer);
            self.known_subjects.insert(row.subject.clone());
            let entry = self.by_subject.entry(row.subject).or_default();
            if collected_at_ms.is_some() {
                entry.has_clocked_row = true;
            }
            let Some(at_ms) = row.at_ms else {
                entry.unparsable_rows += 1;
                continue;
            };
            let reading = row.reading;
            if reading.value.is_none() {
                if reading.denominator.is_some_and(|d| d == 0.0) {
                    entry.zero_denominator += 1;
                } else if reading.denominator.is_some_and(|d| d < 0.0) {
                    entry.negative_denominator += 1;
                } else if reading.numerator.is_none() && reading.denominator.is_some() {
                    entry.numerator_absent += 1;
                } else if reading.missing_term {
                    entry.term_absent += 1;
                } else if reading.numerator.is_none() && reading.denominator.is_none() {
                    entry.both_terms_absent += 1;
                }
            }
            if self.spec.observer_field.is_some() && observer_id.is_none() {
                entry.observer_absent += 1;
            }
            match entry.sightings.entry(at_ms) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(SightingFold::first(
                        snap_id,
                        collected_at_ms,
                        reading,
                        observer_id,
                    ));
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    o.get_mut()
                        .push(snap_id, collected_at_ms, reading, observer_id, &self.snaps);
                }
            }
        }
    }

    /// Convenience helper for in-memory callers holding a [`SeriesInput`].
    pub fn push_input(&mut self, input: &SeriesInput<'_>) {
        self.push_extracted(extract_metric_rows(input, self.spec));
    }

    /// Distinct subjects observed on this metric's surface, in sorted order.
    pub fn subjects(&self) -> Vec<&str> {
        self.known_subjects.iter().map(String::as_str).collect()
    }

    /// Subjects with at least one accumulated row from a clocked snapshot.
    pub(crate) fn clocked_subjects(&self) -> Vec<&str> {
        self.by_subject
            .iter()
            .filter(|(_, acc)| acc.has_clocked_row)
            .map(|(subject, _)| subject.as_str())
            .collect()
    }

    /// Build the full [`Series`] for one subject.
    pub fn build(&self, subject: &str) -> Series {
        self.build_selected(subject, None)
    }

    /// Build the [`Series`] for one subject, scoped to an optional
    /// [`SeriesSelection`] window while preserving full-corpus metrology.
    pub fn build_selected(&self, subject: &str, selection: Option<SeriesSelection>) -> Series {
        let empty = SubjectAccum::default();
        let acc = self.by_subject.get(subject).unwrap_or(&empty);
        build_from_subject_accum(
            acc,
            &self.snaps,
            &self.observers,
            self.surface,
            subject,
            self.spec,
            selection,
        )
    }
}

fn surface_rows<'a>(
    input: &SeriesInput<'a>,
    surface: &str,
    counts: &mut SurfaceCounts,
) -> Option<&'a [Value]> {
    let rows = input
        .responses
        .get(surface)
        .and_then(|b| b.get("data"))
        .and_then(Value::as_array);
    let Some(rows) = rows else {
        // WHY it is absent is recorded in the snapshot's own reachability
        // matrix; read it rather than narrating a cause.
        let failed = input.fetches.iter().any(|f| {
            f.endpoint == surface && matches!(f.outcome, crate::log::FetchOutcome::Failed { .. })
        });
        if failed {
            counts.fetch_failed += 1;
        } else {
            counts.no_surface += 1;
        }
        return None;
    };
    if rows.is_empty() {
        // Empty is not clean (rule 3a): `{"data":[]}` with HTTP 200 means
        // the endpoint returned nothing, which is a different fact from the
        // surface being absent.
        counts.empty_surface += 1;
    }
    Some(rows.as_slice())
}

fn for_each_spec_row<'a>(
    rows: &'a [Value],
    spec: &MetricSpec,
    mut f: impl FnMut(String, &'a Value),
) {
    for row in rows {
        match spec.nested {
            None => {
                if let Some(id) = row.get(spec.subject_field).and_then(Value::as_str) {
                    f(id.to_string(), row);
                }
            }
            Some(nested) => {
                let Some(parent_id) = row
                    .get(spec.subject_field)
                    .and_then(Value::as_str)
                    .filter(|s| !s.trim().is_empty())
                else {
                    continue;
                };
                let Some(children) = row.get(nested.array_field).and_then(Value::as_array) else {
                    continue;
                };
                for child in children {
                    if let Some(child_id) = child
                        .get(nested.child_key_field)
                        .and_then(Value::as_str)
                        .filter(|s| !s.trim().is_empty())
                    {
                        f(format!("{parent_id}:{child_id}"), child);
                    }
                }
            }
        }
    }
}

/// Single-pass index of one metric's surface rows across a snapshot slice,
/// grouped by subject. Thin wrapper over [`SeriesAccumulator`] so slice-based
/// and streaming callers execute the exact same metrology (I27).
pub struct SeriesIndex<'a> {
    acc: SeriesAccumulator<'a>,
}

impl<'a> SeriesIndex<'a> {
    pub fn new(inputs: &[SeriesInput<'a>], spec: &'a MetricSpec) -> Self {
        let mut acc = SeriesAccumulator::new(spec);
        for input in inputs {
            acc.push_input(input);
        }
        SeriesIndex { acc }
    }

    /// Distinct subjects observed on this metric's surface, in sorted order.
    pub fn subjects(&self) -> Vec<&str> {
        self.acc.subjects()
    }

    /// Build the [`Series`] for one subject from the pre-indexed rows.
    pub fn build(&self, subject: &str) -> Series {
        self.acc.build(subject)
    }

    /// Build the [`Series`] for one subject from the pre-indexed rows, scoped
    /// to an optional [`SeriesSelection`] window while preserving full-corpus
    /// settledness and bucket-width metrology.
    pub fn build_selected(&self, subject: &str, selection: Option<SeriesSelection>) -> Series {
        self.acc.build_selected(subject, selection)
    }
}

/// The real builder. Everything metrological lives here and nowhere else (I27).
pub fn build_from(inputs: &[SeriesInput], subject: &str, spec: &MetricSpec) -> Series {
    build_from_selected(inputs, subject, spec, None)
}

fn build_from_selected(
    inputs: &[SeriesInput],
    subject: &str,
    spec: &MetricSpec,
    selection: Option<SeriesSelection>,
) -> Series {
    let mut acc = SeriesAccumulator::new(spec);
    for input in inputs {
        acc.push_extracted(extract_metric_rows_filtered(input, spec, |id| {
            id == subject
        }));
    }
    acc.build_selected(subject, selection)
}

fn build_from_subject_accum(
    acc: &SubjectAccum,
    snaps: &[SnapProvenance],
    observers: &[String],
    surface: SurfaceCounts,
    subject: &str,
    spec: &MetricSpec,
    selection: Option<SeriesSelection>,
) -> Series {
    // Distinguish the reasons a snapshot contributed nothing, because they have
    // different remedies and the reachability matrix already knows which is
    // which (I9). One collapsed note would assert a cause that was never read.
    let SurfaceCounts {
        no_surface,
        empty_surface,
        fetch_failed,
    } = surface;
    let SubjectAccum {
        sightings,
        unparsable_rows,
        term_absent,
        numerator_absent,
        both_terms_absent,
        zero_denominator,
        negative_denominator,
        observer_absent,
        ..
    } = acc;
    let (
        unparsable_rows,
        term_absent,
        numerator_absent,
        both_terms_absent,
        zero_denominator,
        negative_denominator,
        observer_absent,
    ) = (
        *unparsable_rows,
        *term_absent,
        *numerator_absent,
        *both_terms_absent,
        *zero_denominator,
        *negative_denominator,
        *observer_absent,
    );

    // Point spacing, measured rather than assumed. It is bucket width for a
    // vendor source and observation cadence — never coverage — for samples.
    let starts: Vec<u64> = sightings.keys().copied().collect();
    let spacings_ms: std::collections::BTreeSet<u64> =
        starts.windows(2).map(|w| w[1] - w[0]).collect();
    // The smallest observed spacing, IF every other spacing is a whole multiple
    // of it — which is what "contiguous buckets, some of them not observed"
    // looks like from here.
    //
    // Demanding a single uniform spacing instead would cascade:
    // `window_secs: None` also disables `in_progress` and `covered_secs` for
    // EVERY point, so one absent hour would withdraw in-progress detection
    // across a whole series — and collection gaps are guaranteed, not
    // hypothetical. Measured: a client series with one missing hour has
    // spacings {3600, 7200}.
    let gaps = spacings_ms.len().saturating_sub(1);
    let window_secs = match spacings_ms.iter().next().copied() {
        Some(smallest)
            if smallest.is_multiple_of(1000)
                && spacings_ms
                    .iter()
                    .all(|spacing| spacing.is_multiple_of(smallest)) =>
        {
            Some(smallest / 1000)
        }
        // Fewer than two labels proves no cadence. Sub-second residue cannot
        // be represented by `window_secs`; truncating it would fabricate a
        // common spacing and, for vendor rows, interval coverage.
        _ => None,
    };

    let mut points = Vec::new();
    let mut total_points = 0usize;
    let mut unorderable_latest = 0usize;
    for (&at, fold) in sightings {
        let revised = fold.revised;
        let Some((snap_id, reading, observer_id)) = fold.resolve_latest() else {
            if selection
                .as_ref()
                .is_none_or(|selected| selected.contains(at))
            {
                unorderable_latest += 1;
            }
            continue;
        };
        let observer = observer_id.map(|id| observers[id as usize].as_str());
        total_points += 1;
        if selection
            .as_ref()
            .is_some_and(|selected| !selected.contains(at))
        {
            continue;
        }
        let prov = &snaps[snap_id as usize];
        let (from, from_integrity_hash, seen_at) = (
            prov.stamp.as_str(),
            prov.integrity_hash.as_deref(),
            prov.collected_at_ms,
        );
        // Temporal, from the supplying snapshot's own clock.
        // A sampled reading is complete at its instant: no interval is
        // accumulating, so it is never "in progress" and it covers no span.
        // Reporting covered_secs == window_secs would claim the reading
        // describes the whole gap to the next sample — the exact over-read this
        // distinction exists to prevent.
        let (in_progress, covered_secs) = if matches!(spec.source, SourceKind::SnapshotSampled) {
            (Some(false), None)
        } else {
            match (seen_at, window_secs) {
                (Some(seen), Some(w)) => {
                    let end = at.saturating_add(w * 1000);
                    if seen < end {
                        (Some(true), Some(seen.saturating_sub(at) / 1000))
                    } else {
                        (Some(false), Some(w))
                    }
                }
                // No clock, or no bucket width. Absence propagates — and WHICH of
                // the two it was is recorded below. A false cause is worse than a
                // stated absence.
                _ => (None, None),
            }
        };
        points.push(Point {
            at_ms: at,
            window_secs,
            covered_secs,
            value: reading.value,
            numerator: reading.numerator,
            denominator: reading.denominator,
            observer: observer.map(str::to_string),
            from_snapshot: from.to_string(),
            from_snapshot_integrity_hash: from_integrity_hash.map(str::to_string),
            revised,
            in_progress,
            supplier_had_clock: Some(seen_at.is_some()),
        });
    }

    let mut selection = selection;
    if let Some(selected) = selection.as_mut() {
        selected.total_points = total_points;
        selected.unorderable_point_labels = unorderable_latest;
        selected.overlapping_buckets_excluded = if matches!(spec.source, SourceKind::VendorBucketed)
        {
            window_secs.map(|window_secs| {
                let window_ms = window_secs.saturating_mul(1000);
                starts
                    .iter()
                    .filter(|&&at_ms| {
                        at_ms < selected.start_inclusive_ms
                            && at_ms.saturating_add(window_ms) > selected.start_inclusive_ms
                    })
                    .count()
            })
        } else {
            None
        };
    }

    let mut notes: Vec<String> = spec.standing_notes.iter().map(|n| n.to_string()).collect();
    if let Some(selected) = &selection {
        notes.push(
            "the trailing selection filters rendered points and point-derived notes by `at_ms`; \
             spacing, surface-absence, missing-term, and unparsable-row notes describe the FULL \
             source corpus used to establish latest sightings and window metadata"
                .to_string(),
        );
        if let Some(overlapping) = selected.overlapping_buckets_excluded
            && overlapping > 0
        {
            notes.push(format!(
                "{overlapping} vendor bucket(s) start before the selected window but overlap it \
                 and are excluded — `--since` selects bucket START labels, not overlap"
            ));
        }
    }
    if unorderable_latest > 0 {
        notes.push(format!(
            "{unorderable_latest} point label(s) had competing sightings but no orderable latest \
             sighting — a body clock was absent or co-temporal values conflicted, so those points \
             are absent rather than hash-ordered"
        ));
    }
    let revised_count = points.iter().filter(|p| p.revised).count();
    if revised_count > 0 {
        notes.push(format!(
            "{revised_count} point label(s) were reported with different values, terms, or physical \
             observers by different snapshots. The LATEST orderable sighting is used for each, \
             and `from_snapshot` plus its integrity hash name its artifact provenance"
        ));
    }
    if points.iter().any(|p| p.in_progress == Some(true)) {
        notes.push(
            "at least one bucket's interval had not closed at its latest sighting: its magnitude \
             is a partial accumulation and is not comparable to its neighbours. `covered_secs` \
             says how much of the bucket that sighting actually saw"
                .to_string(),
        );
    }
    let clockless = points
        .iter()
        .filter(|p| p.in_progress.is_none() && p.supplier_had_clock == Some(false))
        .count();
    if clockless > 0 {
        notes.push(format!(
            "{clockless} point(s) came from a snapshot with no clock, so whether the bucket had \
             closed is UNKNOWABLE — reported as absent rather than assumed settled"
        ));
    }
    if window_secs.is_none() && points.iter().any(|p| p.in_progress.is_none()) {
        notes.push(
            "no bucket width is claimable, so no point can be judged in-progress — that is a \
             consequence of the width, NOT of a missing clock"
                .to_string(),
        );
    }
    if term_absent > 0 {
        // The term can be absent on every row: the committed capture of this
        // endpoint (tests/fixtures/rpt.json) carries tx_retries on all 676 rows
        // and wifi_tx_attempts on none, because it was taken under a different
        // `attrs` request. Say so, rather than emit valueless points without a
        // note.
        notes.push(
            spec.missing_term_note
                .replace("{n}", &term_absent.to_string()),
        );
    }
    if numerator_absent > 0 {
        notes.push(format!(
            "{numerator_absent} row-sighting(s) carried a denominator without a numerator, so no \
             ratio exists for them"
        ));
    }
    if both_terms_absent > 0 {
        notes.push(format!(
            "{both_terms_absent} row-sighting(s) carried neither numerator nor denominator, so no \
             ratio exists for them"
        ));
    }
    if zero_denominator > 0 {
        notes.push(format!(
            "{zero_denominator} row-sighting(s) carried a zero denominator (idle interval — ratio \
             is undefined, not 0%)"
        ));
    }
    if negative_denominator > 0 {
        notes.push(format!(
            "{negative_denominator} row-sighting(s) carried a negative denominator, so no ratio \
             exists for them"
        ));
    }
    if observer_absent > 0 {
        let field = spec
            .observer_field
            .expect("observer absence is counted only for observer-bearing metrics");
        notes.push(format!(
            "{observer_absent} sample(s) for this subject carried no `{field}` observer. The \
             numeric reading remains visible, but it supplies no physical vantage and cannot \
             enter an observer comparison"
        ));
    }
    for (n, what) in [
        (
            fetch_failed,
            format!(
                "had a FAILED {} fetch (see the snapshot's reachability matrix)",
                spec.surface
            ),
        ),
        (
            no_surface,
            format!(
                "carry no {} surface and no failure record for it — the endpoint is skipped when \
                 the wall clock is unavailable, which is one cause among several",
                spec.surface
            ),
        ),
        (
            empty_surface,
            format!(
                "returned {} with ZERO rows, which is a different fact from the surface being \
                 absent (rule 3a) and from a quiet interval",
                spec.surface
            ),
        ),
    ] {
        if n > 0 {
            notes.push(format!(
                "{n} snapshot(s) {what} — those intervals are unobserved, not quiet"
            ));
        }
    }
    if unparsable_rows > 0 {
        let point_clock = spec.time_field.unwrap_or("snapshot collection clock");
        notes.push(format!(
            "{unparsable_rows} row(s) for this subject carried no usable `{point_clock}` and were \
             skipped — counted here rather than silently dropped, because an unparsable batch \
             would otherwise render as \"{}\"",
            spec.empty_subject_reads_as
        ));
    }
    match spec.source {
        SourceKind::SnapshotSampled => match window_secs {
            None => notes.push(
                "sample instants do not demonstrate a common sampling spacing (or fewer than two \
                 samples exist), so no cadence is claimed; every point still covers no interval"
                    .to_string(),
            ),
            Some(_) => {
                if gaps > 0 {
                    notes.push(format!(
                        "sample instants are NOT evenly spaced: {gaps} distinct spacing(s) beyond \
                         the base were observed. Time between samples is unobserved, not quiet"
                    ));
                }
                notes.push(
                    "`window_secs` is the SMALLEST observed sampling spacing. It describes \
                     cadence only; each sampled point is still an instant and covers no interval"
                        .to_string(),
                );
            }
        },
        SourceKind::VendorBucketed => {
            if window_secs.is_none() {
                notes.push(
                    "bucket starts do not share a common base spacing (or fewer than two buckets \
                     exist), so no bucket width is claimed and every point's window is absent"
                        .to_string(),
                );
            } else {
                if gaps > 0 {
                    notes.push(format!(
                        "bucket starts are NOT contiguous: {gaps} distinct spacing(s) beyond the \
                         base were observed, every one a whole multiple of it. Read as contiguous \
                         buckets with some not observed — the unobserved intervals are absent from \
                         this series entirely, and absent is not quiet"
                    ));
                }
                notes.push(
                    "the width is the SMALLEST observed spacing. If collection never saw two \
                     adjacent buckets, a narrower true bucket cannot be ruled out from spacing alone"
                        .to_string(),
                );
                // Spacing does not establish the aggregation's shape.
                notes.push(
                    "the bucket width above is taken from the SPACING of bucket starts, which \
                     establishes that they tile contiguously and says nothing about the \
                     aggregation's shape — evenly spaced exponentially-weighted readings look identical. What \
                     bears on shape (Measured): an in-progress bucket accumulates \
                     monotonically, never decreases, and never changes after its interval closes"
                        .to_string(),
                );
            }
        }
    }

    let summary = {
        let mut vals: Vec<f64> = points
            .iter()
            .filter(|pt| usable_point(pt))
            .filter_map(|pt| pt.value)
            .collect();
        vals.sort_by(f64::total_cmp);
        match (
            vals.first().copied(),
            vals.last().copied(),
            crate::grade::quantile(&vals, 0.10),
            crate::grade::quantile(&vals, 0.25),
            crate::grade::quantile(&vals, 0.50),
            crate::grade::quantile(&vals, 0.75),
            crate::grade::quantile(&vals, 0.90),
        ) {
            (Some(min), Some(max), Some(p10), Some(q25), Some(median), Some(q75), Some(p90)) => {
                Some(SeriesSummary {
                    usable_points: vals.len(),
                    min,
                    p10,
                    q25,
                    median,
                    q75,
                    p90,
                    max,
                    iqr: q75 - q25,
                })
            }
            _ => None,
        }
    };

    Series {
        schema: SERIES_SCHEMA,
        metric: spec.name,
        metric_meaning: spec.meaning,
        subject: subject.to_string(),
        unit: spec.unit,
        source: spec.source,
        selection,
        unorderable_point_labels: unorderable_latest,
        summary,
        points,
        notes,
    }
}

/// THE metric table — the single hand-maintained list in this module.
/// `spec_for` and `metrics()` derive from it, so adding a metric is one
/// edit.
///
/// A name alone does not tell a caller what the number MEANS, what unit it
/// carries, or — the one that changes how it may be read — whether a point
/// is an instant or a vendor bucket. `series --list-metrics` prints this
/// table for that reason.
pub fn all_specs() -> &'static [&'static MetricSpec] {
    &[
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
    ]
}

/// The spec for a metric name, or `None` if unknown. The CLI's one entry point
/// to the table, so adding a metric does not mean editing a match in main.rs.
/// Look up a registered metric specification by name.
pub fn spec_for(metric: &str) -> Option<&'static MetricSpec> {
    all_specs().iter().copied().find(|s| s.name == metric)
}

/// Every metric name, for the CLI's error text. Derived from the spec table so
/// a new metric cannot be listed in one place and missing from another.
pub fn metrics() -> Vec<&'static str> {
    all_specs().iter().map(|s| s.name).collect()
}

/// The measurement half of a measurement rule (I27): reduce a `Series` to the
/// statistic a rule compares against a threshold, or to the reason it cannot.
///
/// This is the whole point of I27. Before it, each rule re-iterated raw rows and
/// re-derived settledness, the median and the bucket width by hand — 392 lines
/// between two rules, with none of this module's latest-sighting-wins, revision
/// detection or coverage tracking, and both HARDCODING a 3,600,000 ms bucket
/// that this module derives from observed spacing. Two copies of a metrology
/// that had already diverged.
#[derive(Debug, Clone)]
pub struct Measured {
    pub median: f64,
    pub n: usize,
    pub min: f64,
    pub max: f64,
    /// How many contributing points sit on the wrong side of the threshold.
    /// The rule supplies the predicate because the DIRECTION is the rule's
    /// business: a retry share is bad when high, a signal when low.
    pub beyond: usize,
    /// First and last contributing observation instants. Equal for a
    /// median-of-one; one sample establishes an instant and no duration.
    pub first_at_ms: u64,
    pub last_at_ms: u64,
    /// Distinct snapshots that supplied the points used. This IS the corpus, so
    /// the corpus-naming requirement needs no new field anywhere — a finding can
    /// state its provenance because the series already knows it.
    pub corpus: Vec<String>,
    /// Bucket width as DERIVED by this module, never assumed.
    pub window_secs: Option<u64>,
}

/// Why a series could not be reduced. Each variant is a distinct remedy, which
/// is why this is not one string: "nothing was collected" and "not enough was
/// collected yet" send an operator to different places.
#[derive(Debug, Clone)]
pub enum NotMeasurable {
    /// The series has no points at all.
    NoPoints,
    /// Points exist but none carried a usable value.
    NoValues { points: usize },
    /// Fewer settled values than the rule requires.
    TooFew { have: usize, need: usize },
}

/// Reduce a series to `Measured`, counting only points that are SETTLED and
/// VALUED.
///
/// In-progress buckets are excluded rather than averaged in: a 7-minute sample
/// wearing an hour's label is the metrology error these rules exist to avoid.
/// A point whose closedness is unknowable (no clock, or no derivable width) is
/// also excluded — absence propagates rather than being assumed settled.
pub fn measure(
    series: &Series,
    min_points: usize,
    beyond: impl Fn(f64) -> bool,
) -> Result<Measured, NotMeasurable> {
    if series.points.is_empty() {
        return Err(NotMeasurable::NoPoints);
    }
    let usable: Vec<&Point> = series.points.iter().filter(|p| usable_point(p)).collect();
    if usable.is_empty() {
        return Err(NotMeasurable::NoValues {
            points: series.points.len(),
        });
    }
    if usable.len() < min_points {
        return Err(NotMeasurable::TooFew {
            have: usable.len(),
            need: min_points,
        });
    }
    Ok(summarize_points(&usable, &beyond))
}

/// Reduce one series independently by physical observer.
///
/// The grouping belongs beside latest-sighting and median mechanics, not in a
/// rule: otherwise each observer-aware rule would reimplement the metrology.
/// Points without a value or observer stay represented in the `Series` and its
/// notes, but cannot enter a physical-vantage comparison.
pub fn measure_by_observer(series: &Series) -> BTreeMap<String, Measured> {
    let mut grouped: BTreeMap<&str, Vec<&Point>> = BTreeMap::new();
    for point in &series.points {
        if usable_point(point)
            && let Some(observer) = point.observer.as_deref()
        {
            grouped.entry(observer).or_default().push(point);
        }
    }
    grouped
        .into_iter()
        .map(|(observer, points)| (observer.to_string(), summarize_points(&points, &|_| false)))
        .collect()
}

fn usable_point(point: &Point) -> bool {
    point.value.is_some_and(|v| v.is_finite()) && point.in_progress == Some(false)
}

/// Sorted usable (settled, finite) numeric values of a series — built on the
/// same `usable_point` predicate that `measure()` uses, and shared by
/// `grade::grade_one()` and `predict`'s baseline dispersion calculation.
pub fn usable_values(series: &Series) -> Vec<f64> {
    let mut vals: Vec<f64> = series
        .points
        .iter()
        .filter(|pt| usable_point(pt))
        .filter_map(|pt| pt.value)
        .collect();
    vals.sort_by(f64::total_cmp);
    vals
}

fn summarize_points(usable: &[&Point], beyond: &dyn Fn(f64) -> bool) -> Measured {
    debug_assert!(!usable.is_empty());
    let mut vals: Vec<f64> = usable.iter().filter_map(|point| point.value).collect();
    vals.sort_by(f64::total_cmp);
    // The MEDIAN, mean of the two middle values for even n. Written once here
    // because both hand-rolled copies got this wrong at least once: one shipped
    // `v[len/2]`, the upper middle value, under a label that said median.
    let median = if vals.len().is_multiple_of(2) {
        let m = vals.len() / 2;
        (vals[m - 1] + vals[m]) / 2.0
    } else {
        vals[vals.len() / 2]
    };
    let mut corpus: Vec<String> = usable
        .iter()
        .map(|point| match &point.from_snapshot_integrity_hash {
            Some(hash) => format!("{}-{hash}", point.from_snapshot),
            None => point.from_snapshot.clone(),
        })
        .collect();
    corpus.sort();
    corpus.dedup();
    let (Some(first_at_ms), Some(last_at_ms)) = (
        usable.iter().map(|point| point.at_ms).min(),
        usable.iter().map(|point| point.at_ms).max(),
    ) else {
        unreachable!("summarize_points requires non-empty usable slice");
    };
    Measured {
        median,
        n: vals.len(),
        min: vals[0],
        max: vals[vals.len() - 1],
        beyond: vals.iter().filter(|value| beyond(**value)).count(),
        first_at_ms,
        last_at_ms,
        corpus,
        window_secs: usable.iter().find_map(|point| point.window_secs),
    }
}

/// Build a series by metric name from `SeriesInput`s, for callers that hold the
/// decoupled form rather than snapshots.
pub fn build_named_from(inputs: &[SeriesInput], subject: &str, metric: &str) -> Option<Series> {
    spec_for(metric).map(|spec| build_from(inputs, subject, spec))
}

/// Build a selected series while retaining full-corpus metrology.
///
/// Bucket width and revisions are established before points are selected. This
/// is deliberately not `build_named(...).points.retain(...)`: filtering after
/// notes are rendered would let out-of-window revisions describe displayed
/// points, while filtering inputs first would discard the sightings that prove
/// a bucket's width and final value.
pub fn build_named_selected(
    refs: &[SnapshotRef],
    snapshots: &[Snapshot],
    subject: &str,
    metric: &str,
    selection: SeriesSelection,
) -> Option<Series> {
    let inputs: Vec<SeriesInput> = refs
        .iter()
        .zip(snapshots.iter())
        .map(|(r, s)| SeriesInput::of(r, s))
        .collect();
    spec_for(metric).map(|spec| build_from_selected(&inputs, subject, spec, Some(selection)))
}

/// Build a series by metric name. `None` when the metric is unknown — the CLI
/// decides how to complain.
pub fn build_named(
    refs: &[SnapshotRef],
    snapshots: &[Snapshot],
    subject: &str,
    metric: &str,
) -> Option<Series> {
    spec_for(metric).map(|spec| build(refs, snapshots, subject, spec))
}

/// Which subjects the log has buckets for, FOR THIS METRIC. Metric-aware
/// because the two surfaces are keyed differently — an AP list offered as
/// candidates for a client metric would be a confidently wrong suggestion.
pub fn subjects(snapshots: &[Snapshot], metric: &str) -> Vec<String> {
    let Some(spec) = spec_for(metric) else {
        return Vec::new();
    };
    let mut out = std::collections::BTreeSet::new();
    for snap in snapshots {
        if let Some(rows) = snap
            .responses
            .get(spec.surface)
            .and_then(|b| b.get("data"))
            .and_then(Value::as_array)
        {
            for_each_spec_row(rows, spec, |id, _| {
                out.insert(id);
            });
        }
    }
    out.into_iter().collect()
}

fn format_since_request(since_ms: u64) -> String {
    const HOUR_MS: u64 = 3_600_000;
    const DAY_MS: u64 = 24 * HOUR_MS;
    if since_ms >= DAY_MS && since_ms.is_multiple_of(DAY_MS) {
        format!("--since {}d", since_ms / DAY_MS)
    } else if since_ms.is_multiple_of(HOUR_MS) {
        format!("--since {}h", since_ms / HOUR_MS)
    } else {
        format!("{since_ms} ms trailing duration (not a CLI argument)")
    }
}

pub fn render_human(series: &Series) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "series {} · {}\n{} point(s), {} source\n\n",
        series.metric,
        crate::quiet::sanitize_terminal(&series.subject),
        series.points.len(),
        match series.source {
            SourceKind::VendorBucketed => "vendor-bucketed",
            SourceKind::SnapshotSampled => {
                "snapshot-sampled — each point is an INSTANT, not an average over the interval"
            }
        }
    ));
    if let Some(selection) = &series.selection {
        out.push_str(&format!(
            "selection: selected {} of {} point(s) by `at_ms` in {} .. {} inclusive\n\
             request: {}\n\
             exact `at_ms` bounds: {} .. {} inclusive\n\
             anchor: {} ({}) at {}\n",
            series.points.len(),
            selection.total_points,
            crate::quiet::fmt_utc_ms_exact(selection.start_inclusive_ms),
            crate::quiet::fmt_utc_ms_exact(selection.anchor_ms),
            format_since_request(selection.since_ms),
            selection.start_inclusive_ms,
            selection.anchor_ms,
            crate::quiet::sanitize_terminal(&selection.anchor_snapshot_stamp),
            crate::quiet::sanitize_terminal(&selection.anchor_snapshot_integrity_hash),
            crate::quiet::fmt_utc_ms_exact(selection.anchor_ms),
        ));
        if selection.clockless_snapshots > 0 {
            out.push_str(&format!(
                "anchor limitation: {} clockless snapshot(s) cannot be ordered on this axis\n",
                selection.clockless_snapshots
            ));
        }
        if matches!(series.source, SourceKind::VendorBucketed) {
            match selection.overlapping_buckets_excluded {
                Some(count) => out.push_str(&format!(
                    "bucket-start selection: {count} overlapping earlier vendor bucket(s) excluded\n"
                )),
                None => out.push_str(
                    "bucket-start selection: overlap unknowable: vendor bucket width is unknown\n",
                ),
            }
        }
        out.push('\n');
    }
    crate::quiet::push_hanging_wrapped(&mut out, "  ", "  ", series.metric_meaning, 100);
    out.push('\n');

    struct RenderedPoint {
        ts: String,
        value: String,
        window_bracket: String,
        observer: Option<String>,
        vantage: String,
        flags: String,
    }

    let rendered: Vec<RenderedPoint> = series
        .points
        .iter()
        .map(|p| {
            let window = match series.source {
                SourceKind::SnapshotSampled => match p.window_secs {
                    Some(seconds) => format!(
                        "sampled at {} cadence; covers no span",
                        crate::quiet::fmt_span_ms(seconds.saturating_mul(1000))
                    ),
                    None => "sampling interval unknown; covers no span".to_string(),
                },
                SourceKind::VendorBucketed => match (p.window_secs, p.covered_secs) {
                    (Some(w), Some(c)) if c < w => {
                        format!("{}m bucket, only {}m seen", w / 60, c / 60)
                    }
                    (Some(w), _) => format!("{}m bucket", w / 60),
                    (None, _) => "bucket width unknown".to_string(),
                },
            };
            let value = match p.value {
                Some(v) => format!("{v:7.2}{}", series.unit),
                None => format!("{:>7}{}", "—", series.unit),
            };
            let mut flags = Vec::new();
            if p.revised {
                flags.push("revised");
            }
            match p.in_progress {
                Some(true) => flags.push("IN PROGRESS — partial interval"),
                None if p.supplier_had_clock == Some(false) => {
                    flags.push("closed-ness unknowable: supplying snapshot had no clock")
                }
                None => flags.push("closed-ness unknowable: no bucket width"),
                Some(false) => {}
            }
            let vantage = match &p.from_snapshot_integrity_hash {
                Some(hash) => format!(
                    "{} ({})",
                    crate::quiet::sanitize_terminal(&p.from_snapshot),
                    crate::quiet::sanitize_terminal(hash)
                ),
                None => crate::quiet::sanitize_terminal(&p.from_snapshot),
            };
            let observer = p
                .observer
                .as_ref()
                .map(|obs| format!("observer {};", crate::quiet::sanitize_terminal(obs)));
            RenderedPoint {
                ts: crate::quiet::fmt_utc_ms_exact(p.at_ms),
                value,
                window_bracket: format!("[{window}]"),
                observer,
                vantage,
                flags: if flags.is_empty() {
                    String::new()
                } else {
                    format!("  ({})", flags.join(", "))
                },
            }
        })
        .collect();

    let win_w = rendered
        .iter()
        .map(|r| r.window_bracket.chars().count())
        .max()
        .unwrap_or(0);
    let obs_w = rendered
        .iter()
        .filter_map(|r| r.observer.as_ref().map(|o| o.chars().count()))
        .max()
        .unwrap_or(0);

    for r in &rendered {
        let obs_col = if obs_w == 0 {
            String::new()
        } else {
            let cell = r.observer.as_deref().unwrap_or("-");
            format!("  {cell:<obs_w$}")
        };
        out.push_str(&format!(
            "  {}  {}  {:<win_w$}{obs_col}  from {}{}\n",
            r.ts, r.value, r.window_bracket, r.vantage, r.flags
        ));
    }
    if let Some(s) = &series.summary {
        out.push('\n');
        let u = series.unit;
        let text = format!(
            "min {:.2}{u} · p10 {:.2}{u} · q25 {:.2}{u} · median {:.2}{u} · q75 {:.2}{u} · p90 {:.2}{u} · max {:.2}{u} · IQR {:.2}{u}",
            s.min, s.p10, s.q25, s.median, s.q75, s.p90, s.max, s.iqr
        );
        let lead = format!("  summary ({} usable): ", s.usable_points);
        let cont = " ".repeat(lead.chars().count());
        crate::quiet::push_hanging_wrapped(&mut out, &lead, &cont, &text, 100);
    }
    for n in &series.notes {
        out.push('\n');
        crate::quiet::push_hanging_wrapped(
            &mut out,
            "  note: ",
            "        ",
            &crate::quiet::sanitize_terminal(n),
            100,
        );
    }
    out
}
