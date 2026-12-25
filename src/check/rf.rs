//! RF capacity, coverage, and throughput measurement rules.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::fields::{
    Radio, band_of_frequency_mhz, canonical_band, channel_freq_range_mhz_resolved, clients,
    device_display_names, devices, neighbor_seen_ago_secs, neighbors, ranges_overlap,
};

use super::{
    CheckReport, Confidence, Cotemporal, Evidence, Finding, Indeterminate, RULE_AP_RETRY_SHARE,
    RULE_CLIENT_RATE, RULE_CLIENT_SIGNAL, Severity, SleClass, Subject, client_subject, corpus_line,
    exact_median, format_ap_label, non_blank_subjects, normalize_mac_key, not_measurable_reason,
    radio_subject, resolve_cotemporal, subject_for,
};

/// Clients whose PHY rate is CONCENTRATED at the bottom across many samples.
///
/// The shape of this rule is the finding. A single low rate sample means almost
/// nothing — measured on a real corpus, 66 of 77 clients swing by more than 1.5x
/// and some by 136x, because the sampled value is whatever the last frame
/// happened to use and an idle client reads low. So the question is not "is the
/// rate low" but "is it ALWAYS low", and the answer is a proportion.
///
/// Multiplying one rate sample by a day of bytes to rank clients by airtime
/// cost produces a confident table that is an artifact of when the snapshot
/// was taken, which is why this rule is a proportion over many samples.
///
/// It deliberately does NOT claim the client is costing airtime. Airtime needs
/// bytes and rate over the SAME window, and this build has no such pairing.
pub(super) fn rule_client_rate_from_acc(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    index: &crate::series::SeriesAccumulator<'_>,
    wired_only: &std::collections::BTreeSet<String>,
    any_clocked: bool,
    clocked_wireless_instants: usize,
    report: &mut CheckReport,
) {
    let floor = ruleset.thresholds.legacy_rate_kbps();
    let share = ruleset.thresholds.legacy_rate_share();
    if !any_clocked {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLIENT_RATE,
            subject: None,
            reason: "no snapshot in this log carries a collection clock, so instantaneous \
                     stat/sta rate samples cannot be placed in time — absent, not quiet"
                .to_string(),
        });
        return;
    }
    let all_subjects = non_blank_subjects(index.clocked_subjects());
    if all_subjects.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLIENT_RATE,
            subject: None,
            reason: "no clocked snapshot in this log carries stat/sta rows, so no client has a \
                     rate history — absent, not quiet"
                .to_string(),
        });
        return;
    }
    let subjects: Vec<&str> = all_subjects
        .into_iter()
        .filter(|mac| !wired_only.contains(&normalize_mac_key(mac)))
        .collect();
    if subjects.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLIENT_RATE,
            subject: None,
            reason: "stat/sta carried only wired clients — no wireless clients observed; absent, \
                     not clean"
                .to_string(),
        });
        return;
    }

    if clocked_wireless_instants < 8 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLIENT_RATE,
            subject: None,
            reason: format!(
                "fewer than 8 distinct clocked snapshots carry wireless stat/sta rows ({} found; \
                 {} wireless/unclassified subject(s) observed) — too few usable samples to call a \
                 sustained low-rate distribution (needs at least 8; absent, not clean)",
                clocked_wireless_instants,
                subjects.len()
            ),
        });
        return;
    }

    let mut evaluated_any = false;
    for mac in subjects {
        let series = index.build(mac);
        let subject = client_subject(mac, responses);
        // 8 samples, not 3: a proportion needs more support than a median, and
        // 4-of-5 is meaningless over three points.
        let m = match crate::series::measure(&series, 8, |v| v <= floor) {
            Ok(m) => m,
            Err(why) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CLIENT_RATE,
                    subject: Some(subject),
                    reason: not_measurable_reason(&why, "stat/sta", "rate sample", &series),
                });
                continue;
            }
        };
        evaluated_any = true;
        let observed = m.beyond as f64 / m.n as f64;
        if observed < share {
            continue;
        }
        report.findings.push(Finding::new(
            RULE_CLIENT_RATE,
            SleClass::Throughput,
            Severity::Info,
            // Medium, not High: the samples are real but what they IMPLY about
            // cost is not measurable here.
            Confidence::Medium,
            subject,
            format!(
                "PHY rate sits at or below {floor:.0} kbps in {} of {} samples ({:.0}%, threshold \
                 {:.0}%); median {:.0} kbps, best sample {:.0}. This is a DISTRIBUTION over \
                 samples, not a measurement of airtime: a client can be slow and cost nothing if \
                 it moves no data. It is consistent with a legacy or 2.4-only radio, deliberate \
                 power saving, a device that only ever sends small keepalives, and genuine \
                 range \u{2014} and THIS MEASUREMENT CANNOT TELL THEM APART",
                m.beyond,
                m.n,
                observed * 100.0,
                share * 100.0,
                m.median,
                m.max
            ),
            Evidence::at(
                "samples at or below the floor",
                format!("{} of {}", m.beyond, m.n),
                "series",
            ),
            vec![
                Evidence::at("corpus", corpus_line(&m, series.source), "series"),
                Evidence::at(
                    "thresholds in force (thresholds.legacy_rate_kbps / .legacy_rate_share)",
                    format!("{floor:.0} kbps / {:.0}%", share * 100.0),
                    "config",
                ),
                Evidence::at(
                    "why a proportion and not a value",
                    "the sampled rate is whatever the last frame used, so an idle client reads \
                     low. Measured on a real corpus, 66 of 77 clients swing by more than 1.5x \
                     and some by 136x. Persistence is what separates a slow client from an idle \
                     one"
                    .to_string(),
                    "reasoned",
                ),
                Evidence::at(
                    "what this does NOT say",
                    "nothing about airtime cost. Airtime needs bytes and rate over the same \
                     window and this build has no such pairing, so a slow client that moves no \
                     data is indistinguishable here from one that saturates the cell"
                        .to_string(),
                    "check",
                ),
            ],
            format!(
                "run `series --metric client.rx_rate_kbps --subject {mac}` after the client has \
                 been actively moving data, and see samples well above {floor:.0} kbps. If they \
                 appear, the low readings were idle samples and this finding is measuring the \
                 device's duty cycle rather than its capability"
            ),
        ));
    }
    if evaluated_any {
        report.rules_evaluated.insert(RULE_CLIENT_RATE);
    }
}

/// Clients whose MEDIAN hourly signal sits at or below the threshold in force.
///
/// A MEASUREMENT rule under I27: reads a `Series`, never raw rows.
///
/// Median over settled buckets, never a point read, and that is the whole
/// contribution: `stat/sta` gives one instantaneous RSSI, and on one measured
/// deployment a phone read −86.66 dBm for one hour out of 23 while spanning
/// −68.92 to −50.69 in the rest.
///
/// WHAT THE MEDIAN IS DEAF TO, stated because silence must not be read as
/// "coverage checked and fine": a client fine for 12 hours and terrible for 5
/// has a median above the threshold and produces NOTHING. Correct for a rule
/// about SUSTAINED coverage, wrong for a reader who wanted the tail. The
/// excursions remain in `series`; a variability rule is a different rule.
pub(super) fn rule_client_signal_from_acc(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    any_clocked: bool,
    empty_recent: usize,
    index: &crate::series::SeriesAccumulator<'_>,
    report: &mut CheckReport,
) {
    let threshold = ruleset.thresholds.client_signal_dbm();
    if !any_clocked {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLIENT_SIGNAL,
            subject: None,
            reason: "this log carries no collection clock, so a settled hourly bucket cannot be \
                     told from one still accumulating. Averaging a partial hour in with full ones \
                     is the metrology error this rule exists to avoid"
                .to_string(),
        });
        return;
    }
    let subjects = non_blank_subjects(index.subjects());
    if subjects.is_empty() {
        let mut reason = if responses.contains_key("report_hourly_user") {
            "report/hourly.user returned no rows — zero buckets is a recorded fact, not a quiet \
             day"
            .to_string()
        } else {
            "report/hourly.user is absent from this snapshot, so no client has a signal history \
             here — absent, not quiet"
                .to_string()
        };
        if empty_recent >= 3 {
            reason.push_str(&format!(
                "; recent {empty_recent} consecutive snapshot(s) returned HTTP 200 with 0 rows \
                 while stat/sta had active clients (observed on UniFi Network 11.x) — use \
                 `client.ap_signal_dbm`, `throughput.client_tx_retry_sustained`, and `inspect \
                 clients` for live client telemetry"
            ));
        }
        report.indeterminate.push(Indeterminate {
            rule: RULE_CLIENT_SIGNAL,
            subject: None,
            reason,
        });
        return;
    }
    report.rules_evaluated.insert(RULE_CLIENT_SIGNAL);
    for mac in subjects {
        let series = index.build(mac);
        let subject = client_subject(mac, responses);
        let m = match crate::series::measure(&series, 3, |v| v <= threshold) {
            Ok(m) => m,
            Err(why) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CLIENT_SIGNAL,
                    subject: Some(subject),
                    reason: not_measurable_reason(
                        &why,
                        "report/hourly.user",
                        "settled signal-bearing hour",
                        &series,
                    ),
                });
                continue;
            }
        };
        if m.median > threshold {
            continue;
        }
        let mut rest = vec![
            Evidence::at(
                "window span",
                format!(
                    "{} .. {}",
                    crate::quiet::fmt_utc_ms(m.first_at_ms),
                    crate::quiet::fmt_utc_ms(m.last_at_ms)
                ),
                "series",
            ),
            Evidence::at(
                "threshold in force (thresholds.client_signal_dbm)",
                format!("{threshold:.1} dBm"),
                "config",
            ),
            Evidence::at("corpus", corpus_line(&m, series.source), "series"),
            Evidence::at(
                "statistic",
                "median over settled buckets, so one bad hour cannot carry it — for example, \
                 a phone reading -86.66 dBm for one hour of 23 while spanning \
                 -68.92 to -50.69 in the rest"
                    .to_string(),
                "check",
            ),
            Evidence::at(
                "aggregate kind",
                "each bucket is fractional, so it is the controller's average over the hour and \
                 not a reading. WHICH average is undeclared: a dBm mean and a power mean differ \
                 by 7.03 dB on an hour split evenly between -60 and -80"
                    .to_string(),
                "report_hourly_user",
            ),
            Evidence::at(
                "vantage",
                "AP-side receive, and NOT attributable to one AP: this surface carries no `ap` \
                 field and exactly one row per client-hour, so a client that roamed mid-bucket \
                 has its receivers averaged together"
                    .to_string(),
                "report_hourly_user",
            ),
            Evidence::at(
                "threshold source",
                format!(
                    "{threshold:.1} dBm in force. Shipped default -72 is Mist's own Coverage SLE \
                     default; voice deployments are commonly specified 5-7 dB stricter at \
                     -65/-67. Published guidance disagrees and there is no physical constant"
                ),
                "config",
            ),
        ];
        if empty_recent >= 3 {
            rest.push(Evidence::at(
                "recent empty hourly surface",
                format!(
                    "recent {empty_recent} consecutive snapshot(s) returned HTTP 200 with 0 rows \
                     from report/hourly.user while stat/sta had active clients (observed on UniFi \
                     Network 11.x) — this finding reflects older buckets; corroborate with \
                     `client.ap_signal_dbm`, `throughput.client_tx_retry_sustained`, and `inspect \
                     clients`"
                ),
                "fetches",
            ));
        }
        report.findings.push(Finding::new(
            RULE_CLIENT_SIGNAL,
            SleClass::Coverage,
            Severity::Warn,
            Confidence::Medium,
            subject,
            format!(
                "sustained low signal: median {:.1} dBm across {} settled hourly buckets ({} of \
                 them at or below the {threshold:.1} dBm threshold in force, range {:.1} to \
                 {:.1}). This is what the AP HEARS FROM the client, which is not what the client \
                 hears from the AP — and it is the client's own view that decides whether it \
                 roams. It is consistent with distance, an obstruction, a battery-saving client \
                 transmitting at low power, and an AP whose receive chain differs from its \
                 neighbours', and THIS MEASUREMENT CANNOT TELL THEM APART",
                m.median, m.n, m.beyond, m.min, m.max
            ),
            Evidence::at("settled buckets", m.n.to_string(), "series"),
            rest,
            format!(
                "run `series --metric client.signal_dbm --subject {mac}` over a later window and \
                 see the median rise above {threshold:.1} dBm with the client in the same physical \
                 place — which would make this a transient rather than coverage. Alternatively, if \
                 the client is stationary and its median holds while its achieved rate is fine, \
                 the number is describing an uplink budget that is not costing anything"
            ),
        ));
    }
}

/// Sustained transmit-retry share per AP.
///
/// A MEASUREMENT rule under I27: it reads a `Series`, never raw rows. Everything
/// metrological — settledness, the derived bucket width, latest-sighting-wins,
/// revision detection, the median — belongs to `series`. This function owns the
/// threshold, the prose, the falsifier, and the mechanisms it refuses to choose
/// between.
pub(super) fn rule_ap_retry_share_from_acc(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    any_clocked: bool,
    empty_recent: usize,
    index: &crate::series::SeriesAccumulator<'_>,
    report: &mut CheckReport,
) {
    let threshold = ruleset.thresholds.ap_retry_pct();
    // Site-level refusals first. The per-subject loop cannot express these,
    // because with no subjects it does not run at all — and silence there would
    // read as "checked, and every AP is fine" (I15).
    if !any_clocked {
        report.indeterminate.push(Indeterminate {
            rule: RULE_AP_RETRY_SHARE,
            subject: None,
            reason: "no snapshot in this log carries collected_at_ms, so a settled hourly bucket \
                     cannot be told from one still accumulating. Averaging a partial hour in with \
                     full ones is the metrology error this rule exists to avoid"
                .to_string(),
        });
        return;
    }
    let subjects = non_blank_subjects(index.subjects());
    if subjects.is_empty() {
        let present = responses.contains_key("report_hourly_ap");
        let mut reason = if present {
            // Empty is not clean (rule 3a).
            "report/hourly.ap returned no rows — zero buckets is a recorded fact, not a quiet day"
                .to_string()
        } else {
            "report/hourly.ap is absent from this snapshot — absent, not empty, and not quiet"
                .to_string()
        };
        if empty_recent >= 3 {
            reason.push_str(&format!(
                "; recent {empty_recent} consecutive snapshot(s) returned HTTP 200 with 0 rows \
                 while stat/device had active devices (observed on UniFi Network 11.x) — use \
                 `capacity.radio_tx_retry_sustained` for live per-radio retry telemetry"
            ));
        }
        report.indeterminate.push(Indeterminate {
            rule: RULE_AP_RETRY_SHARE,
            subject: None,
            reason,
        });
        return;
    }
    // Recorded HERE, past the guards, not at function entry. A rule that bailed
    // because its surface was absent did not evaluate anything — it refused, and
    // its Indeterminate says so. Recording on entry would make a rule with
    // no data report itself as having run.
    report.rules_evaluated.insert(RULE_AP_RETRY_SHARE);
    for ap in subjects {
        let series = index.build(ap);
        let subject = subject_for(ap, responses);
        // Counted from the series rather than re-derived: `in_progress` is
        // decided temporally by `series`, from the supplying snapshot's clock.
        let unsettled = series
            .points
            .iter()
            .filter(|p| p.in_progress != Some(false))
            .count();
        let m = match crate::series::measure(&series, 3, |v| v > threshold) {
            Ok(m) => m,
            Err(why) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_AP_RETRY_SHARE,
                    subject: Some(subject),
                    reason: not_measurable_reason(&why, "report/hourly.ap", "retry share", &series),
                });
                continue;
            }
        };
        if m.median <= threshold {
            continue;
        }
        let mut rest = vec![
            Evidence::at(
                "window span",
                format!(
                    "{} .. {}",
                    crate::quiet::fmt_utc_ms(m.first_at_ms),
                    crate::quiet::fmt_utc_ms(m.last_at_ms)
                ),
                "series",
            ),
            Evidence::at(
                "buckets excluded as unsettled",
                unsettled.to_string(),
                "series",
            ),
            Evidence::at(
                "threshold in force (thresholds.ap_retry_pct)",
                format!("{threshold:.1}%"),
                "config",
            ),
            Evidence::at("corpus", corpus_line(&m, series.source), "series"),
            Evidence::at(
                "counter shape",
                "vendor terms are fractional, so both are interpolated by the controller and that \
                 derivation is undeclared. That tx_retries is counted over wifi_tx_attempts is \
                 REASONED, not documented: retries never exceed attempts in the corpus and the \
                 vendor buckets the pair together elsewhere, but the base is undeclared and an \
                 \"attempt\" is measurably not a frame"
                    .to_string(),
                "report_hourly_ap",
            ),
            Evidence::at(
                "statistic",
                "median, which is robust to a few mis-apportioned buckets in a way a mean would \
                 not be"
                    .to_string(),
                "check",
            ),
        ];
        if empty_recent >= 3 {
            rest.push(Evidence::at(
                "recent empty hourly surface",
                format!(
                    "recent {empty_recent} consecutive snapshot(s) returned HTTP 200 with 0 rows \
                     from report/hourly.ap while stat/device had active devices (observed on UniFi \
                     Network 11.x) — this finding reflects older buckets; corroborate with \
                     `capacity.radio_tx_retry_sustained`"
                ),
                "fetches",
            ));
        }
        report.findings.push(Finding::new(
            RULE_AP_RETRY_SHARE,
            SleClass::Capacity,
            Severity::Warn,
            Confidence::Medium,
            subject,
            format!(
                "sustained transmit-retry share: median {:.1}% across {} settled hourly bucket(s) \
                 ({} of them above the {threshold:.1}% threshold in force, worst {:.1}%). This is \
                 AP-vantage and transmit-side — it says nothing about any individual client. It \
                 is consistent with range or SNR at the cell edge, co-channel contention, \
                 non-Wi-Fi energy, legacy-rate clients forcing protection, and hidden nodes, and \
                 THIS MEASUREMENT CANNOT TELL THEM APART",
                m.median, m.n, m.beyond, m.max
            ),
            Evidence::at("settled buckets", m.n.to_string(), "series"),
            rest,
            format!(
                "run `series --metric ap.tx_retry_pct --subject {ap}` over a later window and see \
                 the median fall below {threshold:.1}% with `diff` reporting no config change \
                 between the two snapshots — which would make this weather rather than capacity. \
                 Treat a single snapshot's median as weak evidence of \"sustained\" until the \
                 series shows it holding"
            ),
        ));
    }
}

pub(super) const RULE_AIRTIME_NOT_SELF: &str = "capacity.airtime_not_self_sustained";

/// Longitudinal non-self channel airtime (`cu_total - cu_self_rx - cu_self_tx`)
/// across clocked `stat_device` snapshots.
///
/// Strictly `Severity::Info` and `Confidence::Low` (I4 and AGENTS.md rule 5):
/// `radio_table_stats.cu_*` has an undocumented trailing-average window
/// (`Window::Unknown`) and must never be the sole basis for a `Warn` verdict.
/// Decomposes own-site co-channel sibling AP self-airtime when sibling APs share
/// `(band, channel)` in the same snapshot, never coalescing missing fields or
/// clamping negative residuals to 0 (I6a).
struct AirtimeSample {
    ts_ms: u64,
    stamp_id: u32,
    channel: Option<u16>,
    width_mhz: Option<u16>,
    not_self: f64,
    cu_total: f64,
    cu_self_rx: f64,
    cu_self_tx: f64,
    own_site_cochannel_self: Option<f64>,
    sibling_cochannel_count: usize,
    mesh_sibling_cochannel: bool,
}

impl PartialEq for AirtimeSample {
    fn eq(&self, other: &Self) -> bool {
        self.channel == other.channel
            && self.width_mhz == other.width_mhz
            && self.not_self.to_bits() == other.not_self.to_bits()
            && self.cu_total.to_bits() == other.cu_total.to_bits()
            && self.cu_self_rx.to_bits() == other.cu_self_rx.to_bits()
            && self.cu_self_tx.to_bits() == other.cu_self_tx.to_bits()
            && self.own_site_cochannel_self.map(f64::to_bits)
                == other.own_site_cochannel_self.map(f64::to_bits)
            && self.sibling_cochannel_count == other.sibling_cochannel_count
            && self.mesh_sibling_cochannel == other.mesh_sibling_cochannel
    }
}

#[derive(PartialEq)]
enum AirtimeObs {
    Sample(AirtimeSample),
    MissingCu,
    NegativeResidual,
}

struct RadioAirtimeAcc {
    latest_ts_ms: u64,
    latest_radio: Radio,
    operating_channel: Option<u16>,
    operating_width_mhz: Option<u16>,
    obs_by_ts: std::collections::BTreeMap<u64, Cotemporal<AirtimeObs>>,
}

#[derive(Default)]
pub(super) struct AirtimeNotSelfAcc {
    clocked_snap_count: usize,
    by_radio:
        std::collections::BTreeMap<(String, String, Option<u16>, Option<u16>), RadioAirtimeAcc>,
}

impl AirtimeNotSelfAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, snap_radios: &[Radio]) {
        self.clocked_snap_count += 1;
        for radio in snap_radios {
            let radio_key = radio
                .stats
                .as_ref()
                .and_then(|s| s.name.clone())
                .or_else(|| radio.config.as_ref().and_then(|c| c.name.clone()))
                .or_else(|| radio.stats.as_ref().and_then(|s| s.band.clone()))
                .or_else(|| radio.config.as_ref().and_then(|c| c.band.clone()));
            let Some(radio_key) = radio_key else {
                continue;
            };
            let operating_channel = radio.stats.as_ref().and_then(|s| s.channel);
            let operating_width_mhz = radio.stats.as_ref().and_then(|s| s.width_mhz);
            let entry = self
                .by_radio
                .entry((
                    radio.device.mac.clone(),
                    radio_key,
                    operating_channel,
                    operating_width_mhz,
                ))
                .or_insert_with(|| RadioAirtimeAcc {
                    latest_ts_ms: ts_ms,
                    latest_radio: radio.clone(),
                    operating_channel,
                    operating_width_mhz,
                    obs_by_ts: std::collections::BTreeMap::new(),
                });
            if ts_ms >= entry.latest_ts_ms {
                entry.latest_ts_ms = ts_ms;
                entry.latest_radio = radio.clone();
            }

            let Some(stats) = &radio.stats else {
                Cotemporal::push(&mut entry.obs_by_ts, ts_ms, AirtimeObs::MissingCu);
                continue;
            };
            let (Some(cu_total), Some(cu_self_rx), Some(cu_self_tx)) =
                (stats.cu_total, stats.cu_self_rx, stats.cu_self_tx)
            else {
                Cotemporal::push(&mut entry.obs_by_ts, ts_ms, AirtimeObs::MissingCu);
                continue;
            };
            let Some(not_self) = stats.airtime_not_self() else {
                // I6a: cu_total - cu_self_rx - cu_self_tx < 0 yields None,
                // counted explicitly and NEVER clamped to 0.
                Cotemporal::push(&mut entry.obs_by_ts, ts_ms, AirtimeObs::NegativeResidual);
                continue;
            };

            // Own-site co-channel decomposition: identify sibling
            // AP radios in the SAME snapshot operating on the same (band, channel).
            let r_band = stats
                .band
                .as_deref()
                .or_else(|| radio.config.as_ref().and_then(|c| c.band.as_deref()));
            let r_channel = stats.channel;
            let (own_site_cochannel_self, sibling_cochannel_count, mesh_sibling_cochannel) =
                match (r_band, r_channel) {
                    (Some(band), Some(channel)) => {
                        let siblings: Vec<&Radio> = snap_radios
                            .iter()
                            .filter(|other| {
                                if other.device.mac == radio.device.mac {
                                    return false;
                                }
                                let o_band = other
                                    .stats
                                    .as_ref()
                                    .and_then(|s| s.band.as_deref())
                                    .or_else(|| {
                                        other.config.as_ref().and_then(|c| c.band.as_deref())
                                    });
                                let o_channel = other.stats.as_ref().and_then(|s| s.channel);
                                o_band == Some(band) && o_channel == Some(channel)
                            })
                            .collect();
                        if siblings.is_empty() {
                            (Some(0.0), 0, false)
                        } else {
                            let mesh_sharing = radio.device.uplink_type.as_deref()
                                == Some("wireless")
                                || siblings.iter().any(|sib| {
                                    sib.device.uplink_type.as_deref() == Some("wireless")
                                });
                            let mut sum = 0.0;
                            let mut all_present = true;
                            for sib in &siblings {
                                match sib
                                    .stats
                                    .as_ref()
                                    .and_then(|s| Some((s.cu_self_rx?, s.cu_self_tx?)))
                                {
                                    Some((rx, tx)) => sum += rx.value() + tx.value(),
                                    None => {
                                        // Never coalesce missing sibling cu_self_* to 0.
                                        all_present = false;
                                        break;
                                    }
                                }
                            }
                            (
                                if all_present { Some(sum) } else { None },
                                siblings.len(),
                                mesh_sharing,
                            )
                        }
                    }
                    _ => (None, 0, false),
                };

            Cotemporal::push(
                &mut entry.obs_by_ts,
                ts_ms,
                AirtimeObs::Sample(AirtimeSample {
                    ts_ms,
                    stamp_id,
                    channel: operating_channel,
                    width_mhz: operating_width_mhz,
                    not_self: not_self.value(),
                    cu_total: cu_total.value(),
                    cu_self_rx: cu_self_rx.value(),
                    cu_self_tx: cu_self_tx.value(),
                    own_site_cochannel_self,
                    sibling_cochannel_count,
                    mesh_sibling_cochannel,
                }),
            );
        }
    }

    pub(super) fn finish(
        self,
        stamps: &[String],
        ruleset: &crate::ruleset::Ruleset,
        report: &mut CheckReport,
    ) {
        const MIN_SAMPLES: usize = 6;

        fn format_rf_vantage(channel: Option<u16>, width_mhz: Option<u16>) -> String {
            match (channel, width_mhz) {
                (Some(ch), Some(bw)) => format!("channel {ch} @ {bw} MHz"),
                (Some(ch), None) => format!("channel {ch} (width unreported)"),
                (None, Some(bw)) => format!("channel unreported @ {bw} MHz"),
                (None, None) => "channel/width unreported".to_string(),
            }
        }

        let threshold = ruleset.thresholds.airtime_not_self_pct();
        let clocked_snap_count = self.clocked_snap_count;
        if clocked_snap_count < MIN_SAMPLES {
            report.indeterminate.push(Indeterminate {
                rule: RULE_AIRTIME_NOT_SELF,
                subject: None,
                reason: format!(
                    "fewer than {MIN_SAMPLES} clocked stat/device snapshots ({} available) — \
                     sustained non-self airtime requires at least {MIN_SAMPLES} clocked observations; \
                     absent or insufficient history, not clean",
                    clocked_snap_count
                ),
            });
            return;
        }

        let by_radio = self.by_radio;
        if by_radio.is_empty() {
            report.indeterminate.push(Indeterminate {
                rule: RULE_AIRTIME_NOT_SELF,
                subject: None,
                reason: format!(
                    "clocked stat/device snapshots ({} available) carried no identifiable radio \
                     entries — sustained non-self airtime unknowable",
                    clocked_snap_count
                ),
            });
            return;
        }

        let mut evaluated_any = false;
        for acc in by_radio.into_values() {
            let subject = radio_subject(&acc.latest_radio);
            let vantage = format_rf_vantage(acc.operating_channel, acc.operating_width_mhz);
            let (resolved, unorderable_conflicts) = resolve_cotemporal(acc.obs_by_ts);
            let mut samples = Vec::new();
            let mut negative_residual_count = 0usize;
            let mut missing_cu_count = 0usize;
            for (_, obs) in resolved {
                match obs {
                    AirtimeObs::Sample(sample) => samples.push(sample),
                    AirtimeObs::NegativeResidual => negative_residual_count += 1,
                    AirtimeObs::MissingCu => missing_cu_count += 1,
                }
            }
            if samples.len() < MIN_SAMPLES {
                let conflict_note = if unorderable_conflicts > 0 {
                    format!(
                        "; {unorderable_conflicts} co-temporal timestamp(s) dropped as unorderable \
                     due to conflicting values"
                    )
                } else {
                    String::new()
                };
                report.indeterminate.push(Indeterminate {
                    rule: RULE_AIRTIME_NOT_SELF,
                    subject: Some(subject),
                    reason: format!(
                        "too few usable airtime_not_self samples on {vantage}: {} of {MIN_SAMPLES} \
                     required across {} clocked stat/device snapshots ({negative_residual_count} \
                     excluded for negative cu_total - cu_self_rx - cu_self_tx residual, \
                     not clamped to 0; {missing_cu_count} missing cu_* fields{conflict_note})",
                        samples.len(),
                        clocked_snap_count,
                    ),
                });
                continue;
            }
            evaluated_any = true;

            let not_self_vals: Vec<f64> = samples.iter().map(|s| s.not_self).collect();
            let med_not_self = exact_median(&not_self_vals);
            if med_not_self < threshold {
                if unorderable_conflicts > 0 {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_AIRTIME_NOT_SELF,
                        subject: Some(subject),
                        reason: format!(
                            "{unorderable_conflicts} co-temporal timestamp(s) on {vantage} had \
                         conflicting airtime observations and were dropped as unorderable"
                        ),
                    });
                }
                continue;
            }

            let cu_total_vals: Vec<f64> = samples.iter().map(|s| s.cu_total).collect();
            let cu_self_rx_vals: Vec<f64> = samples.iter().map(|s| s.cu_self_rx).collect();
            let cu_self_tx_vals: Vec<f64> = samples.iter().map(|s| s.cu_self_tx).collect();
            let med_cu_total = exact_median(&cu_total_vals);
            let med_cu_self_rx = exact_median(&cu_self_rx_vals);
            let med_cu_self_tx = exact_median(&cu_self_tx_vals);

            let first = samples.first().expect("samples >= MIN_SAMPLES");
            let last = samples.last().expect("samples >= MIN_SAMPLES");
            let sample_vantage = format_rf_vantage(first.channel, first.width_mhz);
            let window = acc
                .latest_radio
                .stats
                .as_ref()
                .map(|s| s.cu_window())
                .unwrap_or(crate::types::Window::Unknown);

            // Own-site co-channel decomposition summary.
            let any_siblings = samples.iter().any(|s| s.sibling_cochannel_count > 0);
            let any_mesh = samples.iter().any(|s| s.mesh_sibling_cochannel);
            let complete_coch: Vec<(f64, f64)> = samples
                .iter()
                .filter_map(|s| s.own_site_cochannel_self.map(|own| (s.not_self, own)))
                .collect();
            let mesh_note = if any_mesh {
                "; co-channel sharing with a wireless mesh parent/child is structural; WARNING: \
             wireless mesh parent/child backhaul airtime is counted in BOTH radios' cu_self_*, \
             so subtracting sibling cu_self_* double-counts mesh backhaul"
            } else {
                ""
            };
            let cochannel_desc = if complete_coch.is_empty() {
                format!(
                    "unavailable in all {} usable snapshot(s) (missing band/channel or sibling \
                 cu_self_* fields; never coalesced to 0){mesh_note}",
                    samples.len()
                )
            } else if !any_siblings && complete_coch.len() == samples.len() {
                format!(
                    "0 own-site siblings on the same primary channel across all {} usable snapshot(s) \
                 (bonded 40/80/160/320 MHz or adjacent-channel siblings with different primary \
                 channels are not excluded)",
                    samples.len()
                )
            } else {
                let own_vals: Vec<f64> = complete_coch.iter().map(|(_, own)| *own).collect();
                let med_own = exact_median(&own_vals);
                let mut nonneg_unattrib = Vec::new();
                let mut neg_unattrib = 0usize;
                for (ns, own) in &complete_coch {
                    let diff = ns - own;
                    if diff < 0.0 {
                        neg_unattrib += 1;
                    } else {
                        nonneg_unattrib.push(diff);
                    }
                }
                let partial_note = if complete_coch.len() < samples.len() {
                    format!(
                        " (computed over {} of {} usable snapshots with complete sibling cu_self_* \
                     data; missing sibling fields never coalesced to 0)",
                        complete_coch.len(),
                        samples.len()
                    )
                } else {
                    String::new()
                };
                if neg_unattrib == 0 {
                    let med_unattrib = exact_median(&nonneg_unattrib);
                    format!(
                        "median own-site same-primary-channel sibling cu_self_* sum {med_own:.1}% \
                     (upper bound on possible own-site primary-channel contribution assuming 100% \
                     mutual CCA audibility at -82 dBm and zero hidden-client/spatial-reuse \
                     effects); median residual (not_self - own) {med_unattrib:.1}% (lower bound \
                     on external/unattributed airtime){partial_note}{mesh_note}"
                    )
                } else {
                    format!(
                        "median own-site same-primary-channel sibling cu_self_* sum {med_own:.1}% \
                     (upper bound on possible own-site primary-channel contribution assuming 100% \
                     mutual CCA audibility at -82 dBm and zero hidden-client/spatial-reuse \
                     effects); lower-bound external/unattributed residual (not_self - own) went \
                     negative in {neg_unattrib} of {} snapshot(s) (not clamped to 0 — different \
                     AP RF vantages, imperfect mutual audibility, spatial reuse, or integer \
                     rounding){partial_note}{mesh_note}",
                        complete_coch.len()
                    )
                }
            };

            let mut rest = vec![
                Evidence::at(
                    "operating vantage (channel / width)",
                    sample_vantage.clone(),
                    "stat_device",
                ),
                Evidence::at(
                    "raw medians (cu_total / cu_self_rx / cu_self_tx)",
                    format!("{med_cu_total:.1}% / {med_cu_self_rx:.1}% / {med_cu_self_tx:.1}%"),
                    "stat_device",
                ),
                Evidence::at(
                    "own-site co-channel decomposition",
                    cochannel_desc,
                    "stat_device",
                ),
                Evidence::at(
                    "window span",
                    format!(
                        "{} .. {} ({} usable samples; {} -> {})",
                        crate::quiet::fmt_utc_ms_exact(first.ts_ms),
                        crate::quiet::fmt_utc_ms_exact(last.ts_ms),
                        samples.len(),
                        stamps[first.stamp_id as usize],
                        stamps[last.stamp_id as usize]
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "threshold in force (thresholds.airtime_not_self_pct)",
                    format!("{threshold:.1}% (Assumed/Sourced policy)"),
                    "config",
                ),
                Evidence::at(
                    "trailing-average window",
                    format!(
                        "{window:?}: radio_table_stats.cu_* trailing-average window is undocumented \
                     by Ubiquiti; multi-snapshot median corroboration is strictly Info/Low and \
                     never a standalone verdict"
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "CCA sensitivity bias",
                    "802.11 CCA senses co-channel Wi-Fi from ~-82 dBm but adjacent-channel and \
                 non-Wi-Fi energy only from ~-62 dBm, so this metric systematically under-counts \
                 non-Wi-Fi interference (which shows up as retries instead)"
                        .to_string(),
                    "reasoned",
                ),
                Evidence::at(
                    "metric independence",
                    "cu_total, cu_self_rx, cu_self_tx, and airtime_not_self are arithmetically \
                 dependent — one underlying observation, not independent findings"
                        .to_string(),
                    "check",
                ),
            ];
            if negative_residual_count > 0 {
                rest.push(Evidence::at(
                "negative residuals excluded",
                format!(
                    "{negative_residual_count} snapshot(s) had cu_total - cu_self_rx - cu_self_tx \
                     < 0 and were excluded rather than clamped to 0"
                ),
                "stat_device",
            ));
            }
            if unorderable_conflicts > 0 {
                rest.push(Evidence::at(
                    "co-temporal conflicts dropped",
                    format!(
                        "{unorderable_conflicts} timestamp(s) had conflicting co-temporal airtime \
                     observations and were dropped as unorderable"
                    ),
                    "series",
                ));
            }

            report.findings.push(Finding::new(
                RULE_AIRTIME_NOT_SELF,
                SleClass::Capacity,
                Severity::Info,
                Confidence::Low,
                subject,
                format!(
                    "sustained non-self channel airtime on {sample_vantage}: median \
                 {med_not_self:.1}% across {} clocked snapshots (threshold {threshold:.1}%; raw \
                 medians cu_total={med_cu_total:.1}%, cu_self_rx={med_cu_self_rx:.1}%, \
                 cu_self_tx={med_cu_self_tx:.1}%). Corroboration only (Window::Unknown; \
                 Info/Low): `radio_table_stats.cu_*` uses an undocumented trailing-average \
                 window, and CCA (-82 dBm Wi-Fi vs -62 dBm non-Wi-Fi) under-counts non-Wi-Fi \
                 energy. Consistent with own-site co-channel AP traffic, neighboring Wi-Fi BSSs, \
                 or high-duty-cycle non-Wi-Fi energy — and THIS MEASUREMENT CANNOT TELL THEM APART",
                    samples.len()
                ),
                Evidence::at(
                    "median airtime_not_self",
                    format!("{med_not_self:.1}% ({} samples)", samples.len()),
                    "stat_device",
                ),
                rest,
                "compare `cu_total` and `airtime_not_self` on a sibling radio operating on a \
             different channel in the same band, or measure during an off-peak quiet window to \
             separate neighboring Wi-Fi traffic from continuous non-Wi-Fi duty cycle"
                    .to_string(),
            ));
        }

        if evaluated_any {
            report.rules_evaluated.insert(RULE_AIRTIME_NOT_SELF);
        }
    }
}

pub(super) const RULE_OWN_SITE_CHANNEL_OVERLAP: &str = "capacity.own_site_channel_overlap";

/// What a radio reports operating on.
struct Operating<'a> {
    stats: &'a crate::fields::RadioStats,
    band: &'static str,
    channel: u16,
    width_mhz: u16,
    range: (u32, u32),
}

/// The band, channel, width and occupied range a radio reports operating on,
/// or the reason they cannot be known. A reason is always recorded by the
/// caller: a radio left out of an overlap comparison without a word reads as
/// a radio that overlaps nothing.
fn operating_range(radio: &Radio) -> Result<Operating<'_>, String> {
    let operating = radio.stats.as_ref().and_then(|stats| {
        let channel = stats.channel.filter(|&c| c > 0)?;
        let width_mhz = stats.width_mhz.filter(|&w| w > 0)?;
        Some((stats, channel, width_mhz))
    });
    let Some((stats, channel, width_mhz)) = operating else {
        return Err(
            "radio reports no operating channel and width in stat/device — it may be off, \
             or the access point offline; the frequencies it occupies, if any, are unknown"
                .to_string(),
        );
    };
    let config_band = radio.config.as_ref().and_then(|c| c.band.as_deref());
    let Some(raw_band) = stats.band.as_deref().or(config_band) else {
        return Err(format!(
            "radio reports channel {channel} @ {width_mhz} MHz but no band, and a channel \
             number does not name one (1, 5, 9, 13 and 149-177 exist in more than one band) — \
             the frequencies it occupies are unknown"
        ));
    };
    let Some(band) = canonical_band(raw_band) else {
        return Err(format!(
            "radio reports band {raw_band:?}, which is not one this tool has a channel plan \
             for — the frequencies it occupies are unknown"
        ));
    };
    match channel_freq_range_mhz_resolved(
        Some(band),
        u32::from(channel),
        u32::from(width_mhz),
        None,
        stats.extchannel,
    ) {
        Some(range) => Ok(Operating {
            stats,
            band,
            channel,
            width_mhz,
            range,
        }),
        None => Err(format!(
            "radio reports {band} channel {channel} @ {width_mhz} MHz (extchannel {}), which \
             does not name exactly one occupied range — the frequencies it occupies are unknown",
            stats
                .extchannel
                .map_or_else(|| "absent".to_string(), |e| e.to_string())
        )),
    }
}

/// Said wherever a per-radio airtime or retry reading decides a severity.
/// Both are trailing averages, read once, from the newest snapshot.
const TRAILING_AVERAGE_NOTE: &str = "each is one reading of a trailing average over a window \
                                     the controller does not document";

/// Own-site co-channel / bonded-channel overlap across different APs.
///
/// Uses `channel_freq_range_mhz_resolved` + `ranges_overlap` over operating
/// `radio_table_stats` to detect overlapping spectrum between different APs.
/// Excludes wireless mesh parent-child backhaul pairs (which lock channels by
/// necessity). Uncorroborated spectral overlap is reported as a planning
/// candidate (`Severity::Info`, `Confidence::Medium`), and upgraded to
/// `Severity::Warn` (`Confidence::Medium`) ONLY when BOTH overlapping radios
/// also show elevated `airtime_not_self >= airtime_not_self_pct` or
/// `tx_retries_pct >= ap_retry_pct`.
pub(super) fn rule_own_site_channel_overlap(
    responses: &Map<String, Value>,
    radios: &[Radio],
    ruleset: &crate::ruleset::Ruleset,
    report: &mut CheckReport,
) {
    struct OperatingRadio<'a> {
        radio: &'a Radio,
        radio_name: Option<&'a str>,
        band: &'static str,
        channel: u16,
        width_mhz: u16,
        range: (u32, u32),
        airtime_not_self: Option<f64>,
        tx_retries_pct: Option<f64>,
    }

    let airtime_threshold = ruleset.thresholds.airtime_not_self_pct();
    let retry_threshold = ruleset.thresholds.ap_retry_pct();

    let mut uplink_parent_by_mac: BTreeMap<String, String> = BTreeMap::new();
    if let Some(devs) = devices(responses) {
        for dev in devs {
            if dev.uplink_type.as_deref() == Some("wireless")
                && let Some(parent_mac) = dev.uplink_ap_mac
            {
                uplink_parent_by_mac.insert(dev.mac, parent_mac);
            }
        }
    }

    let mut known: Vec<OperatingRadio<'_>> = Vec::new();
    for radio in radios {
        let Operating {
            stats,
            band,
            channel,
            width_mhz,
            range,
        } = match operating_range(radio) {
            Ok(known) => known,
            Err(reason) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_OWN_SITE_CHANNEL_OVERLAP,
                    subject: Some(radio_subject(radio)),
                    reason,
                });
                continue;
            }
        };
        let radio_name = stats
            .name
            .as_deref()
            .or_else(|| radio.config.as_ref().and_then(|c| c.name.as_deref()));
        known.push(OperatingRadio {
            radio,
            radio_name,
            band,
            channel,
            width_mhz,
            range,
            airtime_not_self: stats.airtime_not_self().map(|p| p.value()),
            tx_retries_pct: stats.tx_retries_pct.map(|p| p.value()),
        });
    }

    // The comparison is between different access points, so two radios on one
    // of them are not enough to say anything.
    let access_points: std::collections::BTreeSet<&str> =
        known.iter().map(|k| k.radio.device.mac.as_str()).collect();
    if access_points.len() < 2 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_OWN_SITE_CHANNEL_OVERLAP,
            subject: None,
            reason: format!(
                "fewer than 2 access points in stat/device carry a radio with known operating \
                 (band, channel, width_mhz) ({} radio(s) on {} access point(s)) — own-site \
                 channel overlap unknowable",
                known.len(),
                access_points.len()
            ),
        });
        return;
    }

    report.rules_evaluated.insert(RULE_OWN_SITE_CHANNEL_OVERLAP);
    known.sort_by(|a, b| {
        a.radio
            .device
            .mac
            .cmp(&b.radio.device.mac)
            .then_with(|| a.band.cmp(b.band))
            .then_with(|| a.channel.cmp(&b.channel))
    });

    let ng_radio_count = known.iter().filter(|k| k.band == "ng").count();

    for i in 0..known.len() {
        for j in (i + 1)..known.len() {
            let a = &known[i];
            let b = &known[j];
            if a.radio.device.mac == b.radio.device.mac {
                continue;
            }
            if !ranges_overlap(a.range, b.range) {
                continue;
            }

            // Exclude wireless mesh parent-child uplink pairs: a mesh child's
            // backhaul radio locks to its parent's channel by necessity.
            let a_child_of_b = a.radio.device.uplink_type.as_deref() == Some("wireless")
                && uplink_parent_by_mac
                    .get(&a.radio.device.mac)
                    .map(String::as_str)
                    == Some(b.radio.device.mac.as_str())
                && (matches!(a.band, "na" | "6e")
                    || a.radio.device.uplink_channel == Some(a.channel));
            let b_child_of_a = b.radio.device.uplink_type.as_deref() == Some("wireless")
                && uplink_parent_by_mac
                    .get(&b.radio.device.mac)
                    .map(String::as_str)
                    == Some(a.radio.device.mac.as_str())
                && (matches!(b.band, "na" | "6e")
                    || b.radio.device.uplink_channel == Some(b.channel));
            if a_child_of_b || b_child_of_a {
                continue;
            }

            let overlap_mhz = a.range.1.min(b.range.1) - a.range.0.max(b.range.0);
            let is_elevated = |r: &OperatingRadio<'_>| {
                r.airtime_not_self.is_some_and(|v| v >= airtime_threshold)
                    || r.tx_retries_pct.is_some_and(|v| v >= retry_threshold)
            };
            let a_elevated = is_elevated(a);
            let b_elevated = is_elevated(b);
            let corroborated = a_elevated && b_elevated;
            let severity = if corroborated {
                Severity::Warn
            } else {
                Severity::Info
            };

            let label_of = |r: &OperatingRadio<'_>| match &r.radio.device.name {
                Some(n) => format!("{n} ({})", r.radio.device.mac),
                None => r.radio.device.mac.clone(),
            };
            let a_label = label_of(a);
            let b_label = label_of(b);
            let fmt_opt_pct = |v: Option<f64>| {
                v.map(|x| format!("{x:.1}%"))
                    .unwrap_or_else(|| "absent".to_string())
            };
            let pigeonhole_note = if a.band == "ng" && ng_radio_count > 3 {
                format!(
                    " On 2.4 GHz with {ng_radio_count} AP radios, sharing {{1, 6, 11}} is \
                     expected by the pigeonhole principle; place channel-sharing APs farthest \
                     apart and reduce 2.4 GHz TX power."
                )
            } else {
                String::new()
            };
            let corr_summary = if corroborated {
                " Corroborated by elevated non-self airtime or TX retries on both overlapping \
                 radios."
            } else {
                " Planning candidate only (uncorroborated): spectral overlap alone does not prove \
                 mutual CCA audibility or contention without elevated airtime or retries on both \
                 radios."
            };

            report.findings.push(Finding::new(
                RULE_OWN_SITE_CHANNEL_OVERLAP,
                SleClass::Capacity,
                severity,
                Confidence::Medium,
                radio_subject(a.radio),
                format!(
                    "own-site channel overlap ({overlap_mhz} MHz) on {} between {a_label} \
                     (ch {} @ {} MHz, {}-{} MHz) and {b_label} (ch {} @ {} MHz, {}-{} MHz). \
                     Co-channel or overlapping own-site APs share CCA airtime whenever they can \
                     hear each other above ~-82 dBm.{corr_summary}{pigeonhole_note}",
                    a.band,
                    a.channel,
                    a.width_mhz,
                    a.range.0,
                    a.range.1,
                    b.channel,
                    b.width_mhz,
                    b.range.0,
                    b.range.1
                ),
                Evidence::at(
                    format!("radio A ({a_label})"),
                    format!(
                        "{} ch {} @ {} MHz ({}-{} MHz)",
                        a.radio_name.unwrap_or(a.band),
                        a.channel,
                        a.width_mhz,
                        a.range.0,
                        a.range.1
                    ),
                    "stat_device",
                ),
                vec![
                    Evidence::at(
                        format!("radio B ({b_label})"),
                        format!(
                            "{} ch {} @ {} MHz ({}-{} MHz)",
                            b.radio_name.unwrap_or(b.band),
                            b.channel,
                            b.width_mhz,
                            b.range.0,
                            b.range.1
                        ),
                        "stat_device",
                    ),
                    Evidence::at("spectral overlap", format!("{overlap_mhz} MHz"), "check"),
                    Evidence::at(
                        "corroboration",
                        format!(
                            "{}: radio A (airtime_not_self={}, tx_retries_pct={}); radio B \
                             (airtime_not_self={}, tx_retries_pct={}); gates >= \
                             {airtime_threshold:.1}% / >= {retry_threshold:.1}%; \
                             {TRAILING_AVERAGE_NOTE}",
                            if corroborated {
                                "corroborated on both radios -> Warn"
                            } else {
                                "uncorroborated planning candidate -> Info"
                            },
                            fmt_opt_pct(a.airtime_not_self),
                            fmt_opt_pct(a.tx_retries_pct),
                            fmt_opt_pct(b.airtime_not_self),
                            fmt_opt_pct(b.tx_retries_pct),
                        ),
                        "stat_device",
                    ),
                    Evidence::at(
                        "band AP radio count",
                        if a.band == "ng" {
                            format!("{ng_radio_count} 2.4 GHz AP radio(s)")
                        } else {
                            format!("{} band", a.band)
                        },
                        "stat_device",
                    ),
                ],
                "reassign one of the overlapping AP radios to a non-overlapping channel (or \
                 narrow its channel width) and confirm in `stat/device` that their frequency \
                 ranges no longer overlap; or verify via `stat/rogueap` / physical separation \
                 that the two APs cannot hear each other above the -82 dBm CCA threshold"
                    .to_string(),
            ));
        }
    }
}

pub(super) const RULE_NEIGHBOR_CCI_STRONG: &str = "capacity.neighbor_cci_strong";

/// Strong external neighboring BSS overlap heard from an AP's exact vantage
/// (`stat/rogueap` joined to `stat/device` on `neighbor.ap_mac == radio.device.mac`).
///
/// Active co-channel overlap requires `last_seen` within `300s` of snapshot
/// `collected_at_ms` (Measured on UniFi 11.1.61: on-channel strong sightings
/// have median elapsed age `27s`, whereas vendor `age` stays frozen in `0..=29s`
/// at `report_time` and is omitted on older rows). Off-channel candidate-channel
/// exclusion keeps all strong placed sightings in the scan because AP background
/// sweeps refresh off-channel neighbors roughly hourly (Measured median `3,502s`
/// on 11.1.61). `Info` by default; upgraded to `Warn` ONLY when that same
/// `(device, radio)` also shows elevated `airtime_not_self` or `tx_retries_pct`.
pub(super) fn rule_neighbor_cci_strong(
    responses: &Map<String, Value>,
    radios: Option<&[Radio]>,
    collected_at_ms: Option<u64>,
    ruleset: &crate::ruleset::Ruleset,
    report: &mut CheckReport,
) {
    const STALE_AGE_SECS: u64 = 300;
    const STD_NG_CHANNELS: &[u32] = &[1, 6, 11];
    const STD_NA_20: &[u32] = &[
        36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
        149, 153, 157, 161, 165,
    ];
    const STD_NA_40: &[u32] = &[36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157];
    const STD_NA_80: &[u32] = &[36, 52, 100, 116, 132, 149];
    const STD_NA_160: &[u32] = &[36, 100];
    const STD_6E_PSC: &[u32] = &[
        5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213,
    ];
    const STD_6E_160: &[u32] = &[5, 37, 69, 101, 133, 165, 197];

    let Some(radios) = radios else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_NEIGHBOR_CCI_STRONG,
            subject: None,
            reason: "stat/device absent from this snapshot — cannot join neighbor sightings to AP \
                     radios"
                .to_string(),
        });
        return;
    };
    let Some(all_neighbors) = neighbors(responses) else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_NEIGHBOR_CCI_STRONG,
            subject: None,
            reason: "stat/rogueap absent from this snapshot — neighboring BSS environment \
                     unknowable"
                .to_string(),
        });
        return;
    };
    if all_neighbors.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_NEIGHBOR_CCI_STRONG,
            subject: None,
            reason: "stat/rogueap returned 0 rows — empty is not clean; neighbor scan \
                     may be disabled or unpopulated"
                .to_string(),
        });
        return;
    }

    let cci_threshold = ruleset.thresholds.neighbor_cci_dbm();
    let airtime_threshold = ruleset.thresholds.airtime_not_self_pct();
    let retry_threshold = ruleset.thresholds.ap_retry_pct();

    let mut evaluated_any = false;
    let mut operating_radios = 0usize;
    for radio in radios {
        let Operating {
            stats,
            band,
            channel,
            width_mhz,
            range: radio_range,
        } = match operating_range(radio) {
            Ok(known) => known,
            Err(reason) => {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_NEIGHBOR_CCI_STRONG,
                    subject: Some(radio_subject(radio)),
                    reason,
                });
                continue;
            }
        };
        operating_radios += 1;

        // Mandatory vantage join (I5): only sightings heard by THIS exact AP,
        // and of those only the ones on this radio's band or on no band that
        // can be told. Every count below is of that population and, apart
        // from `heard`, `unattributed` and `no_signal_count`, of sightings at
        // or above the threshold: a weak one is out of scope whatever else
        // is wrong with it.
        let mut heard = 0usize;
        let mut unattributed = 0usize;
        let mut stale_overlapping = 0usize;
        let mut stale_unplaced = 0usize;
        let mut no_signal_count = 0usize;
        let mut stale_count = 0usize;
        let mut unknown_width_count = 0usize;
        let mut unplaced_count = 0usize;
        type StrongSighting<'a> = (
            &'a crate::fields::NeighborBss,
            f64,
            (u32, u32),
            u32,
            Option<u64>,
        );
        let mut active_strong: Vec<StrongSighting<'_>> = Vec::new();
        let mut candidate_strong_ranges: Vec<(u32, u32)> = Vec::new();
        for n in &all_neighbors {
            if n.ap_mac != radio.device.mac {
                continue;
            }
            // The sighting's band: the one it names, or failing that the one
            // its centre frequency lies in. A sighting on this band shows
            // the access point scanned it. One whose band cannot be told is
            // still weighed below, but vouches for no band.
            let sighting_band = n
                .band
                .as_deref()
                .and_then(canonical_band)
                .or_else(|| n.center_freq_mhz.and_then(band_of_frequency_mhz));
            match sighting_band {
                Some(other) if other != band => continue,
                Some(_) => heard += 1,
                None => unattributed += 1,
            }
            let Some(n_sig) = n.signal.map(|d| d.value()) else {
                no_signal_count += 1;
                continue;
            };
            if n_sig < cci_threshold {
                continue;
            }
            let seen_ago = neighbor_seen_ago_secs(n.last_seen_secs, collected_at_ms);
            if seen_ago.is_some_and(|a| a > STALE_AGE_SECS) {
                stale_count += 1;
                // An old sighting that sat on this radio's frequencies is
                // worth a word when nothing current overlaps: whether it is
                // still there is unknown. So is one that cannot be placed,
                // since it may have sat here. Any placed strong sighting still
                // disqualifies off-channel candidate recommendations because
                // AP off-channel background scans run roughly hourly (Measured:
                // median 3,502s on UniFi 11.1.61).
                let placed = n
                    .channel
                    .zip(n.width_mhz.filter(|&w| w > 0))
                    .and_then(|(ch, bw)| {
                        channel_freq_range_mhz_resolved(
                            n.band.as_deref(),
                            ch,
                            bw,
                            n.center_freq_mhz,
                            None,
                        )
                    });
                match placed {
                    Some(range) => {
                        candidate_strong_ranges.push(range);
                        if ranges_overlap(radio_range, range) {
                            stale_overlapping += 1;
                        }
                    }
                    None => stale_unplaced += 1,
                }
                continue;
            }
            let Some(n_ch) = n.channel else {
                unplaced_count += 1;
                continue;
            };
            let Some(n_bw) = n.width_mhz.filter(|&w| w > 0) else {
                unknown_width_count += 1;
                continue;
            };
            let Some(n_range) = channel_freq_range_mhz_resolved(
                n.band.as_deref(),
                n_ch,
                n_bw,
                n.center_freq_mhz,
                None,
            ) else {
                unplaced_count += 1;
                continue;
            };
            candidate_strong_ranges.push(n_range);
            active_strong.push((n, n_sig, n_range, n_bw, seen_ago));
        }

        if heard == 0 {
            // An access point with nothing in range and one that reported no
            // scan on this band look the same here.
            report.indeterminate.push(Indeterminate {
                rule: RULE_NEIGHBOR_CCI_STRONG,
                subject: Some(radio_subject(radio)),
                reason: format!(
                    "this access point reported no sighting on {band} in stat/rogueap — nothing \
                     in range and no scan on this band are indistinguishable, so the \
                     neighborhood of {band} ch {channel} @ {width_mhz} MHz is unobserved, not \
                     clear{}",
                    if unattributed > 0 {
                        format!(
                            " ({unattributed} sighting(s) it did report have a band that \
                             cannot be told from the band and centre frequency they carry, so \
                             they cannot be attributed to this band)"
                        )
                    } else {
                        String::new()
                    }
                ),
            });
            continue;
        }
        evaluated_any = true;

        let mut overlapping: Vec<StrongSighting<'_>> = active_strong
            .iter()
            .copied()
            .filter(|(_, _, n_range, _, _)| ranges_overlap(radio_range, *n_range))
            .collect();
        if overlapping.is_empty() {
            let mut unassessed: Vec<String> = Vec::new();
            if unplaced_count > 0 {
                unassessed.push(format!(
                    "{unplaced_count} that could not be placed (channel or centre frequency \
                     missing, or channel, width and centre frequency not fitting together)"
                ));
            }
            if unknown_width_count > 0 {
                unassessed.push(format!("{unknown_width_count} with no channel width"));
            }
            let mut reasons: Vec<String> = Vec::new();
            if !unassessed.is_empty() {
                reasons.push(format!(
                    "sighting(s) at >= {cci_threshold:.1} dBm heard by this AP could not be \
                     compared: {}",
                    unassessed.join(", ")
                ));
            }
            if no_signal_count > 0 {
                reasons.push(format!(
                    "{no_signal_count} with no signal reading, which may or may not be that \
                     strong"
                ));
            }
            if stale_overlapping > 0 {
                reasons.push(format!(
                    "{stale_overlapping} that overlapped this channel when last heard, more \
                     than {STALE_AGE_SECS}s ago, and may or may not still be there"
                ));
            }
            if stale_unplaced > 0 {
                reasons.push(format!(
                    "{stale_unplaced} last heard more than {STALE_AGE_SECS}s ago that could not \
                     be placed, so whether they overlapped was not assessed"
                ));
            }
            if !reasons.is_empty() {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_NEIGHBOR_CCI_STRONG,
                    subject: Some(radio_subject(radio)),
                    reason: format!(
                        "{} — no comparable sighting overlaps {band} ch {channel} @ \
                         {width_mhz} MHz; whether these do was not assessed",
                        reasons.join("; ")
                    ),
                });
            }
            continue;
        }
        overlapping.sort_by(|a, b| b.1.total_cmp(&a.1));

        let verified_fresh_count = overlapping
            .iter()
            .filter(|(.., seen_ago)| seen_ago.is_some_and(|a| a <= STALE_AGE_SECS))
            .count();
        let age_unknown_count = overlapping
            .iter()
            .filter(|(.., seen_ago)| seen_ago.is_none())
            .count();

        let (strongest, strongest_sig, _, strongest_bw, _) = overlapping[0];
        let strongest_bssid = strongest.bssid.as_deref().unwrap_or("<unknown-bssid>");
        let strongest_essid = strongest
            .essid
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("<hidden>");
        let strongest_ch = strongest.channel.unwrap_or(0);

        let airtime_ns = stats.airtime_not_self().map(|p| p.value());
        let tx_retry = stats.tx_retries_pct.map(|p| p.value());
        let elevated_airtime = airtime_ns.is_some_and(|v| v >= airtime_threshold);
        let elevated_retry = tx_retry.is_some_and(|v| v >= retry_threshold);
        let corroborated = elevated_airtime || elevated_retry;
        let severity = if corroborated {
            Severity::Warn
        } else {
            Severity::Info
        };

        let std_candidates: &[u32] = match (band, width_mhz) {
            ("ng", _) => STD_NG_CHANNELS,
            ("na", 20) => STD_NA_20,
            ("na", 40) => STD_NA_40,
            ("na", 80) => STD_NA_80,
            ("na", 160) => STD_NA_160,
            ("na", _) => STD_NA_40,
            ("6e", 160) => STD_6E_160,
            ("6e", _) => STD_6E_PSC,
            _ => &[],
        };
        // The candidates are a fixed list of commonly used channels, not
        // every channel the band has. One with no single placement at this
        // width (two legal ones, or none) cannot be compared, and is listed
        // as such, not folded into the channels found occupied.
        let mut compared: Vec<(u32, (u32, u32))> = Vec::new();
        let mut not_placed: Vec<String> = Vec::new();
        for &cand_ch in std_candidates {
            match channel_freq_range_mhz_resolved(
                Some(band),
                cand_ch,
                u32::from(width_mhz),
                None,
                None,
            ) {
                Some(range) => compared.push((cand_ch, range)),
                None => not_placed.push(cand_ch.to_string()),
            }
        }
        let unobserved_channels: Vec<String> = compared
            .iter()
            .filter(|(_, cand_range)| {
                !candidate_strong_ranges
                    .iter()
                    .any(|n_range| ranges_overlap(*cand_range, *n_range))
            })
            .map(|(c, _)| c.to_string())
            .collect();
        let compared_list = compared
            .iter()
            .map(|(c, _)| c.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        let mut unobserved_desc = if compared.is_empty() {
            format!(
                "no candidate channel has a single placement at {width_mhz} MHz, so none was compared"
            )
        } else if unobserved_channels.is_empty() {
            format!(
                "none of [{compared_list}] at {width_mhz} MHz (each had a strong overlapping \
                 sighting >= {cci_threshold:.1} dBm from this AP's vantage)"
            )
        } else {
            format!(
                "[{}] at {width_mhz} MHz, of the candidates [{compared_list}] (0 strong \
                 overlapping sightings from this AP's vantage)",
                unobserved_channels.join(", ")
            )
        };
        if !not_placed.is_empty() {
            unobserved_desc.push_str(&format!(
                "; candidates [{}] have no single placement at {width_mhz} MHz and were not \
                 compared",
                not_placed.join(", ")
            ));
        }
        unobserved_desc.push_str(
            "; channels outside the candidate list were not checked; passive scan coverage is \
             not a full spectrum survey",
        );

        let corr_desc = match (airtime_ns, tx_retry, corroborated) {
            (Some(a), Some(r), true) => format!(
                "corroborated (Warn): airtime_not_self={a:.1}% (gate {airtime_threshold:.1}%), \
                 tx_retries_pct={r:.1}% (gate {retry_threshold:.1}%)"
            ),
            (Some(a), None, true) => format!(
                "corroborated (Warn): airtime_not_self={a:.1}% (gate {airtime_threshold:.1}%)"
            ),
            (None, Some(r), true) => {
                format!("corroborated (Warn): tx_retries_pct={r:.1}% (gate {retry_threshold:.1}%)")
            }
            (a, r, false) => format!(
                "uncorroborated (Info): airtime_not_self={}, tx_retries_pct={} — strong beacon \
                 alone does not prove airtime contention",
                a.map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "absent".to_string()),
                r.map(|v| format!("{v:.1}%"))
                    .unwrap_or_else(|| "absent".to_string())
            ),
            _ => unreachable!(),
        };

        let mut rest = vec![
            Evidence::at(
                "strong overlapping neighbors",
                format!(
                    "{} sighting(s) >= {cci_threshold:.1} dBm ({verified_fresh_count} verified \
                     fresh with last_seen within {STALE_AGE_SECS}s of snapshot, \
                     {age_unknown_count} with age unknown; \
                     also at that strength, on this band or on no band that could be told, \
                     and not compared as active overlap: {stale_count} \
                     stale > {STALE_AGE_SECS}s, {unknown_width_count} with no channel width, \
                     {unplaced_count} that could not be placed; {no_signal_count} more had no \
                     signal reading)",
                    overlapping.len()
                ),
                "stat_rogueap",
            ),
            Evidence::at(
                "hearing AP vantage",
                format!(
                    "{} operating on {band} ch {channel} @ {width_mhz} MHz ({}-{} MHz)",
                    radio.device.mac, radio_range.0, radio_range.1
                ),
                "stat_device",
            ),
            Evidence::at(
                "corroboration",
                format!("{corr_desc}; {TRAILING_AVERAGE_NOTE}"),
                "stat_device",
            ),
            Evidence::at(
                "channels with no strong overlapping sighting in this scan",
                unobserved_desc,
                "stat_rogueap",
            ),
            Evidence::at(
                "threshold in force (thresholds.neighbor_cci_dbm)",
                format!("{cci_threshold:.1} dBm (>= 10 dB above -82 dBm CCA preamble detect)"),
                "config",
            ),
        ];
        if overlapping.len() > 1 {
            let others: Vec<String> = overlapping
                .iter()
                .skip(1)
                .take(4)
                .map(|(n, sig, _, bw, _)| {
                    format!(
                        "{} ({}, ch {} @ {bw} MHz, {sig:.1} dBm)",
                        n.bssid.as_deref().unwrap_or("<unknown>"),
                        n.essid
                            .as_deref()
                            .filter(|s| !s.is_empty())
                            .unwrap_or("<hidden>"),
                        n.channel.unwrap_or(0)
                    )
                })
                .collect();
            rest.push(Evidence::at(
                "additional strong overlapping neighbors",
                others.join("; "),
                "stat_rogueap",
            ));
        }

        report.findings.push(Finding::new(
            RULE_NEIGHBOR_CCI_STRONG,
            SleClass::Capacity,
            severity,
            Confidence::Medium,
            radio_subject(radio),
            format!(
                "{} neighboring BSS sighting(s) ({verified_fresh_count} verified fresh, \
                 {age_unknown_count} age unknown) overlap {band} ch {channel} @ {width_mhz} MHz \
                 at >= {cci_threshold:.1} dBm from this AP's vantage; strongest is \
                 {strongest_bssid} ({strongest_essid}) on ch {strongest_ch} @ {strongest_bw} MHz \
                 at {strongest_sig:.1} dBm.{}",
                overlapping.len(),
                if corroborated {
                    " Corroborated by elevated non-self airtime or TX retries on this same radio."
                } else {
                    " Not corroborated by elevated airtime or retries on this radio — an idle \
                     neighboring beacon above -72 dBm consumes minimal airtime."
                }
            ),
            Evidence::at(
                "strongest overlapping neighbor",
                format!(
                    "{strongest_bssid} ({strongest_essid}) ch {strongest_ch} @ {strongest_bw} \
                     MHz, {strongest_sig:.1} dBm"
                ),
                "stat_rogueap",
            ),
            rest,
            {
                let wireless_uplink = radio.device.uplink_type.as_deref() == Some("wireless");
                let sibling_radios: Vec<&Radio> = radios
                    .iter()
                    .filter(|r| r.device.mac == radio.device.mac)
                    .collect();
                let same_channel_radios = sibling_radios
                    .iter()
                    .filter(|r| r.stats.as_ref().and_then(|s| s.channel) == Some(channel))
                    .count();
                let any_sibling_unknown_channel = sibling_radios
                    .iter()
                    .any(|r| r.stats.as_ref().and_then(|s| s.channel).is_none());
                let unambiguous_mesh_uplink = wireless_uplink
                    && radio.device.uplink_channel == Some(channel)
                    && same_channel_radios == 1
                    && !any_sibling_unknown_channel;
                let has_candidates = !unobserved_channels.is_empty();
                let direct_action = if has_candidates {
                    format!(
                        "move this radio to one of the listed channels with no strong overlapping \
                         sighting in this scan (passive scan coverage is not a full spectrum \
                         survey; or re-check `stat/rogueap` after the neighbor vacates or drops \
                         below {cci_threshold:.1} dBm)"
                    )
                } else {
                    format!(
                        "this scan identified no candidate channel to move to — narrow channel \
                         width if > 20 MHz, or re-check `stat/rogueap` after the neighbor vacates \
                         or drops below {cci_threshold:.1} dBm"
                    )
                };
                if unambiguous_mesh_uplink {
                    if has_candidates {
                        format!(
                            "this radio carries the wireless mesh uplink on ch {channel} and must \
                             follow its upstream mesh parent (pinning this radio directly would \
                             break the backhaul) — move the upstream mesh parent radio that sets \
                             this channel to one of the candidates with no strong overlapping \
                             sighting in either parent or child scan (passive scan coverage is not \
                             a full spectrum survey; or re-check `stat/rogueap` after the neighbor \
                             vacates or drops below {cci_threshold:.1} dBm) and verify whether \
                             `airtime_not_self` and `tx_retries_pct` decline"
                        )
                    } else {
                        format!(
                            "this radio carries the wireless mesh uplink on ch {channel} and must \
                             follow its upstream mesh parent (pinning this radio directly would \
                             break the backhaul), and this scan identified no candidate channel to \
                             move to — check the upstream parent's scan, narrow channel width if \
                             > 20 MHz, or re-check `stat/rogueap` after the neighbor vacates or \
                             drops below {cci_threshold:.1} dBm and verify whether \
                             `airtime_not_self` and `tx_retries_pct` decline"
                        )
                    }
                } else if wireless_uplink
                    && (radio.device.uplink_channel.is_none()
                        || (radio.device.uplink_channel == Some(channel)
                            && (same_channel_radios > 1 || any_sibling_unknown_channel)))
                {
                    format!(
                        "if this radio carries the device's wireless mesh uplink, move the \
                         upstream mesh parent radio that sets its channel instead of pinning this \
                         radio directly; otherwise {direct_action} and verify whether \
                         `airtime_not_self` and `tx_retries_pct` decline"
                    )
                } else {
                    format!(
                        "{direct_action} and verify whether `airtime_not_self` and \
                         `tx_retries_pct` decline"
                    )
                }
            },
        ));
    }

    // Evaluated means some radio's neighborhood was compared. A radio that
    // reported no sighting on its band has its own entry above.
    if evaluated_any {
        report.rules_evaluated.insert(RULE_NEIGHBOR_CCI_STRONG);
    } else if operating_radios == 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_NEIGHBOR_CCI_STRONG,
            subject: None,
            reason: "no AP radio in stat/device had known operating (band, channel, width_mhz) to \
                     join against stat/rogueap"
                .to_string(),
        });
    }
}

pub(super) const RULE_RADIO_TX_RETRY_SUSTAINED: &str = "capacity.radio_tx_retry_sustained";

/// Longitudinal per-radio transmit retry share from
/// `stat_device.radio_table_stats[].tx_retries_pct` across clocked snapshots.
///
/// Strictly `Severity::Info` and `Confidence::Low` (I4 and AGENTS.md
/// rule 5): `radio_table_stats.tx_retries_pct` is an undocumented trailing
/// average (`Window::Unknown`) and must never be the sole basis for a `Warn`
/// verdict. Continues operating on UniFi 11.x even when `stat/report/hourly.ap`
/// returns empty.
struct RetrySample {
    ts_ms: u64,
    stamp_id: u32,
    pct: f64,
}

impl PartialEq for RetrySample {
    fn eq(&self, other: &Self) -> bool {
        self.pct.to_bits() == other.pct.to_bits()
    }
}

#[derive(PartialEq)]
enum RetryObs {
    Sample(RetrySample),
    Missing,
}

struct RadioRetryEntry {
    latest_ts_ms: u64,
    latest_radio: Radio,
    obs_by_ts: BTreeMap<u64, Cotemporal<RetryObs>>,
}

#[derive(Default)]
pub(super) struct RadioTxRetryAcc {
    clocked_snap_count: usize,
    by_radio: BTreeMap<(String, String), RadioRetryEntry>,
}

impl RadioTxRetryAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, snap_radios: &[Radio]) {
        self.clocked_snap_count += 1;
        for radio in snap_radios {
            let radio_key = radio
                .stats
                .as_ref()
                .and_then(|s| s.name.clone())
                .or_else(|| radio.config.as_ref().and_then(|c| c.name.clone()))
                .or_else(|| radio.stats.as_ref().and_then(|s| s.band.clone()))
                .or_else(|| radio.config.as_ref().and_then(|c| c.band.clone()));
            let Some(radio_key) = radio_key else {
                continue;
            };
            let entry = self
                .by_radio
                .entry((radio.device.mac.clone(), radio_key))
                .or_insert_with(|| RadioRetryEntry {
                    latest_ts_ms: ts_ms,
                    latest_radio: radio.clone(),
                    obs_by_ts: BTreeMap::new(),
                });
            if ts_ms >= entry.latest_ts_ms {
                entry.latest_ts_ms = ts_ms;
                entry.latest_radio = radio.clone();
            }

            match radio.stats.as_ref().and_then(|s| s.tx_retries_pct) {
                Some(pct) => {
                    Cotemporal::push(
                        &mut entry.obs_by_ts,
                        ts_ms,
                        RetryObs::Sample(RetrySample {
                            ts_ms,
                            stamp_id,
                            pct: pct.value(),
                        }),
                    );
                }
                None => {
                    Cotemporal::push(&mut entry.obs_by_ts, ts_ms, RetryObs::Missing);
                }
            }
        }
    }

    pub(super) fn finish(
        self,
        stamps: &[String],
        ruleset: &crate::ruleset::Ruleset,
        report: &mut CheckReport,
    ) {
        const MIN_SAMPLES: usize = 6;
        let threshold = ruleset.thresholds.ap_retry_pct();
        let clocked_snap_count = self.clocked_snap_count;

        if clocked_snap_count < MIN_SAMPLES {
            report.indeterminate.push(Indeterminate {
                rule: RULE_RADIO_TX_RETRY_SUSTAINED,
                subject: None,
                reason: format!(
                    "fewer than {MIN_SAMPLES} clocked stat/device snapshots ({} available) — \
                     sustained per-radio TX retry requires at least {MIN_SAMPLES} clocked \
                     observations; absent or insufficient history, not clean",
                    clocked_snap_count
                ),
            });
            return;
        }

        let by_radio = self.by_radio;
        if by_radio.is_empty() {
            report.indeterminate.push(Indeterminate {
                rule: RULE_RADIO_TX_RETRY_SUSTAINED,
                subject: None,
                reason: format!(
                    "clocked stat/device snapshots ({} available) carried no identifiable radio \
                     entries — sustained per-radio TX retry unknowable",
                    clocked_snap_count
                ),
            });
            return;
        }

        let mut evaluated_any = false;
        for acc in by_radio.into_values() {
            let subject = radio_subject(&acc.latest_radio);
            let (resolved, unorderable_conflicts) = resolve_cotemporal(acc.obs_by_ts);
            let mut samples = Vec::new();
            let mut missing_count = 0usize;
            for (_, obs) in resolved {
                match obs {
                    RetryObs::Sample(s) => samples.push(s),
                    RetryObs::Missing => missing_count += 1,
                }
            }
            if samples.len() < MIN_SAMPLES {
                let conflict_note = if unorderable_conflicts > 0 {
                    format!(
                        "; {unorderable_conflicts} co-temporal timestamp(s) dropped as unorderable \
                     due to conflicting values"
                    )
                } else {
                    String::new()
                };
                report.indeterminate.push(Indeterminate {
                rule: RULE_RADIO_TX_RETRY_SUSTAINED,
                subject: Some(subject),
                reason: format!(
                    "too few usable tx_retries_pct samples: {} of {MIN_SAMPLES} required across \
                     {} clocked stat/device snapshots ({missing_count} missing tx_retries_pct \
                     fields{conflict_note})",
                    samples.len(),
                    clocked_snap_count
                ),
            });
                continue;
            }
            evaluated_any = true;

            let vals: Vec<f64> = samples.iter().map(|s| s.pct).collect();
            let med = exact_median(&vals);
            if med < threshold {
                if unorderable_conflicts > 0 {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_RADIO_TX_RETRY_SUSTAINED,
                        subject: Some(subject),
                        reason: format!(
                            "{unorderable_conflicts} co-temporal timestamp(s) had conflicting \
                         tx_retries_pct observations and were dropped as unorderable"
                        ),
                    });
                }
                continue;
            }

            let min_v = vals.iter().copied().fold(f64::INFINITY, f64::min);
            let max_v = vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let first = samples.first().expect("samples >= MIN_SAMPLES");
            let last = samples.last().expect("samples >= MIN_SAMPLES");
            let window = acc
                .latest_radio
                .stats
                .as_ref()
                .map(|s| s.cu_window())
                .unwrap_or(crate::types::Window::Unknown);

            let mut rest = vec![
                Evidence::at(
                    "window span",
                    format!(
                        "{} .. {} ({} usable samples; {} -> {})",
                        crate::quiet::fmt_utc_ms_exact(first.ts_ms),
                        crate::quiet::fmt_utc_ms_exact(last.ts_ms),
                        samples.len(),
                        stamps[first.stamp_id as usize],
                        stamps[last.stamp_id as usize]
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "threshold in force (thresholds.ap_retry_pct)",
                    format!("{threshold:.1}%"),
                    "config",
                ),
                Evidence::at(
                    "trailing-average window",
                    format!(
                        "{window:?}: radio_table_stats.tx_retries_pct is an undocumented trailing \
                     average; capped at Info/Low corroboration and never a standalone Warn verdict"
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "UniFi 11.x resilience",
                    "derived per-radio from stat/device.radio_table_stats[].tx_retries_pct, so it \
                 continues operating on UniFi 11.x even when stat/report/hourly.ap returns empty"
                        .to_string(),
                    "stat_device",
                ),
            ];
            if unorderable_conflicts > 0 {
                rest.push(Evidence::at(
                    "co-temporal conflicts dropped",
                    format!(
                        "{unorderable_conflicts} timestamp(s) had conflicting co-temporal \
                     tx_retries_pct observations and were dropped as unorderable"
                    ),
                    "series",
                ));
            }

            report.findings.push(Finding::new(
            RULE_RADIO_TX_RETRY_SUSTAINED,
            SleClass::Capacity,
            Severity::Info,
            Confidence::Low,
            subject,
            format!(
                "sustained per-radio TX retry share: median {med:.1}% across {} clocked snapshots \
                 (range {min_v:.1}%..{max_v:.1}%, threshold {threshold:.1}%). Corroboration only \
                 (Window::Unknown; Info/Low): `radio_table_stats.tx_retries_pct` is an \
                 undocumented trailing average, though this per-radio \
                 measurement continues operating on UniFi 11.x even when `stat/report/hourly.ap` \
                 returns empty. Consistent with co-channel contention, hidden nodes, non-Wi-Fi \
                 interference, or a single weak/power-saving client — and THIS MEASUREMENT CANNOT \
                 TELL THEM APART",
                samples.len()
            ),
            Evidence::at(
                "median tx_retries_pct",
                format!(
                    "{med:.1}% ({} samples; range {min_v:.1}%..{max_v:.1}%)",
                    samples.len()
                ),
                "stat_device",
            ),
            rest,
            format!(
                "corroborate against settled hourly buckets (`capacity.ap_retry_share` when \
                 `report/hourly.ap` is populated) and per-client `stat/sta` retry counters; if \
                 retries are isolated to a single weak client or drop below {threshold:.1}% after \
                 changing channel, this is not sustained radio-wide interference"
            ),
        ));
        }

        if evaluated_any {
            report.rules_evaluated.insert(RULE_RADIO_TX_RETRY_SUSTAINED);
        }
    }
}

pub(super) const RULE_CLIENT_TX_RETRY_SUSTAINED: &str = "throughput.client_tx_retry_sustained";

struct ClientTsSlot {
    retry: Cotemporal<Option<f64>>,
    signal: Cotemporal<Option<f64>>,
    powersave: Cotemporal<Option<bool>>,
    any_retry_some: bool,
}

#[derive(Default)]
struct ClientRetryEntry {
    obs_by_ts: BTreeMap<u64, ClientTsSlot>,
    aps: BTreeSet<String>,
}

/// Streaming accumulator for `throughput.client_tx_retry_sustained`.
#[derive(Default)]
pub(super) struct ClientTxRetryAcc {
    clocked_snap_count: usize,
    by_client: BTreeMap<String, ClientRetryEntry>,
}

impl ClientTxRetryAcc {
    pub(super) fn push(&mut self, ts_ms: u64, rows: Option<&[crate::fields::ClientRf]>) {
        self.clocked_snap_count += 1;
        let Some(rows) = rows else {
            return;
        };
        for c in rows {
            let Some(raw_mac) = c.mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                continue;
            };
            let mac = normalize_mac_key(raw_mac);
            let acc = self.by_client.entry(mac).or_default();
            let retry_pct = c.wifi_tx_retries_pct.map(|p| p.value());
            let sig = c.signal.map(|s| s.value());
            let ps = c.powersave_enabled;
            match acc.obs_by_ts.entry(ts_ms) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(ClientTsSlot {
                        retry: Cotemporal::One(retry_pct),
                        signal: Cotemporal::One(sig),
                        powersave: Cotemporal::One(ps),
                        any_retry_some: retry_pct.is_some(),
                    });
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    let slot = o.get_mut();
                    slot.retry.merge(retry_pct);
                    slot.signal.merge(sig);
                    slot.powersave.merge(ps);
                    slot.any_retry_some |= retry_pct.is_some();
                }
            }
            if let Some(ap) = c.ap_mac.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                acc.aps.insert(normalize_mac_key(ap));
            }
        }
    }

    pub(super) fn finish(
        self,
        responses: &Map<String, Value>,
        ruleset: &crate::ruleset::Ruleset,
        wired_only: &BTreeSet<String>,
        report: &mut CheckReport,
    ) {
        const MIN_RETRY_SAMPLES: usize = 8;
        const MIN_PIN_SIGNAL_SAMPLES: usize = 3;

        let retry_threshold = ruleset.thresholds.client_tx_retry_pct();
        let signal_threshold = ruleset.thresholds.client_signal_dbm();
        let clocked_snap_count = self.clocked_snap_count;

        if clocked_snap_count == 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_CLIENT_TX_RETRY_SUSTAINED,
                subject: None,
                reason:
                    "no snapshot in this log carries a collection clock, so per-client stat/sta \
                         TX retry observations cannot be placed in time — absent, not quiet"
                        .to_string(),
            });
            return;
        }

        let by_client: BTreeMap<String, ClientRetryEntry> = self
            .by_client
            .into_iter()
            .filter(|(mac, _)| !wired_only.contains(mac))
            .collect();
        let mut clocked_retry_snapshots: BTreeSet<u64> = BTreeSet::new();
        for acc in by_client.values() {
            for (&ts_ms, slot) in &acc.obs_by_ts {
                if slot.any_retry_some {
                    clocked_retry_snapshots.insert(ts_ms);
                }
            }
        }

        let ap_names = device_display_names(responses);
        let mut evaluated_any = false;

        // 1. Sustained per-client TX retry percentage (>= 8 clocked observations).
        if clocked_retry_snapshots.len() < MIN_RETRY_SAMPLES {
            report.indeterminate.push(Indeterminate {
                rule: RULE_CLIENT_TX_RETRY_SUSTAINED,
                subject: None,
                reason: format!(
                    "fewer than {MIN_RETRY_SAMPLES} distinct clocked snapshots carry stat/sta \
                     wifi_tx_retries_percentage ({} found across {} clocked snapshots) — sustained \
                     per-client TX retry unknowable (absent, not clean)",
                    clocked_retry_snapshots.len(),
                    clocked_snap_count
                ),
            });
        } else {
            let mut undersampled_clients: usize = 0;
            let mut evaluated_retry_any = false;

            for (mac, acc) in &by_client {
                let mut retry_vals = Vec::new();
                let mut retry_conflicts = 0usize;
                for slot in acc.obs_by_ts.values() {
                    match slot.retry {
                        Cotemporal::One(Some(v)) => retry_vals.push(v),
                        Cotemporal::One(None) => {}
                        Cotemporal::Conflict => retry_conflicts += 1,
                    }
                }
                if retry_vals.len() < MIN_RETRY_SAMPLES {
                    undersampled_clients += 1;
                    continue;
                }
                evaluated_retry_any = true;
                evaluated_any = true;

                let med_retry = exact_median(&retry_vals);
                if med_retry < retry_threshold {
                    continue;
                }

                let min_retry = retry_vals.iter().copied().fold(f64::INFINITY, f64::min);
                let max_retry = retry_vals.iter().copied().fold(f64::NEG_INFINITY, f64::max);

                let sig_vals: Vec<f64> = acc
                    .obs_by_ts
                    .values()
                    .filter_map(|slot| match slot.signal {
                        Cotemporal::One(Some(v)) => Some(v),
                        _ => None,
                    })
                    .collect();
                let sig_str = if sig_vals.is_empty() {
                    "absent".to_string()
                } else {
                    format!(
                        "{:.1} dBm ({} samples)",
                        exact_median(&sig_vals),
                        sig_vals.len()
                    )
                };

                let ps_vals: Vec<bool> = acc
                    .obs_by_ts
                    .values()
                    .filter_map(|slot| match slot.powersave {
                        Cotemporal::One(Some(v)) => Some(v),
                        _ => None,
                    })
                    .collect();
                let ps_str = if ps_vals.is_empty() {
                    "absent".to_string()
                } else {
                    let ps_true = ps_vals.iter().filter(|&&b| b).count();
                    format!(
                        "{ps_true}/{} ({:.0}%)",
                        ps_vals.len(),
                        (ps_true as f64 * 100.0) / ps_vals.len() as f64
                    )
                };

                let aps_str = if acc.aps.is_empty() {
                    "absent".to_string()
                } else {
                    acc.aps
                        .iter()
                        .map(|ap| format_ap_label(ap, &ap_names))
                        .collect::<Vec<_>>()
                        .join(", ")
                };

                let mut rest = vec![
                    Evidence::at(
                        "threshold in force (thresholds.client_tx_retry_pct)",
                        format!("{retry_threshold:.1}%"),
                        "config",
                    ),
                    Evidence::at("associated_ap(s)", aps_str.clone(), "stat_sta"),
                    Evidence::at("median_signal (AP uplink)", sig_str.clone(), "stat_sta"),
                    Evidence::at("powersave_enabled_share", ps_str.clone(), "stat_sta"),
                    Evidence::at(
                        "window of each reading",
                        format!(
                            "{:?}: wifi_tx_retries_percentage is the controller's trailing \
                         percentage over an interval it does not document. The median is over \
                         snapshot instants, so it says how often the reading was high, not \
                         how long",
                            crate::types::Window::Unknown
                        ),
                        "stat_sta",
                    ),
                ];
                if retry_conflicts > 0 {
                    rest.push(Evidence::at(
                        "co-temporal conflicts dropped",
                        format!(
                            "{retry_conflicts} timestamp(s) had conflicting co-temporal \
                         wifi_tx_retries_percentage values and were dropped"
                        ),
                        "series",
                    ));
                }

                report.findings.push(Finding::new(
                RULE_CLIENT_TX_RETRY_SUSTAINED,
                SleClass::Throughput,
                Severity::Warn,
                Confidence::Medium,
                client_subject(mac, responses),
                format!(
                    "sustained per-client TX retry share: median {med_retry:.1}% across {} \
                     clocked stat/sta observations (range {min_retry:.1}%..{max_retry:.1}%, \
                     threshold {retry_threshold:.1}%; AP(s): {aps_str}; median signal: {sig_str}; \
                     powersave_enabled: {ps_str}). Consistent with weak edge coverage, hidden \
                     nodes, local interference, or a battery-saving/sleeping IoT radio missing \
                     AP frames during sleep transitions — and THIS MEASUREMENT CANNOT TELL THEM \
                     APART",
                    retry_vals.len()
                ),
                Evidence::at(
                    "median wifi_tx_retries_percentage",
                    format!(
                        "{med_retry:.1}% ({} samples; range {min_retry:.1}%..{max_retry:.1}%)",
                        retry_vals.len()
                    ),
                    "stat_sta",
                ),
                rest,
                format!(
                    "observe this client while actively awake and transmitting (or move it closer \
                     to its AP): if wifi_tx_retries_percentage drops below {retry_threshold:.1}% \
                     when awake, the elevated retries reflect powersave sleep/wake behavior rather \
                     than an RF link fault"
                ),
            ));
            }

            if evaluated_retry_any {
                if undersampled_clients > 0 {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_CLIENT_TX_RETRY_SUSTAINED,
                        subject: Some(Subject::Site {
                            scope: "clients".to_string(),
                        }),
                        reason: format!(
                            "{undersampled_clients} wireless client(s) had fewer than \
                         {MIN_RETRY_SAMPLES} usable wifi_tx_retries_percentage observations and \
                         were not evaluated for sustained TX retries"
                        ),
                    });
                }
            } else {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_CLIENT_TX_RETRY_SUSTAINED,
                    subject: None,
                    reason: format!(
                        "no wireless client reached {MIN_RETRY_SAMPLES} usable co-temporally \
                     resolved wifi_tx_retries_percentage observations — sustained per-client TX \
                     retry unknowable"
                    ),
                });
            }
        }

        // 2. Weak fixed-AP pin check: newest snapshot `fixed_ap_enabled == true`
        //    paired with median signal <= `thresholds.client_signal_dbm` across
        //    >= 3 clocked observations.
        if let Some(newest_clients) = clients(responses) {
            for c in newest_clients {
                if c.fixed_ap_enabled != Some(true) {
                    continue;
                }
                let Some(raw_mac) = c.mac.as_deref().map(str::trim).filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let mac = normalize_mac_key(raw_mac);
                if wired_only.contains(&mac) {
                    continue;
                }
                let Some(acc) = by_client.get(&mac) else {
                    continue;
                };
                let sig_vals: Vec<f64> = acc
                    .obs_by_ts
                    .values()
                    .filter_map(|slot| match slot.signal {
                        Cotemporal::One(Some(v)) => Some(v),
                        _ => None,
                    })
                    .collect();
                if sig_vals.len() < MIN_PIN_SIGNAL_SAMPLES {
                    continue;
                }
                evaluated_any = true;

                let med_sig = exact_median(&sig_vals);
                if med_sig > signal_threshold {
                    continue;
                }

                let pinned_ap = c
                    .fixed_ap_mac
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(|m| format_ap_label(&normalize_mac_key(m), &ap_names))
                    .unwrap_or_else(|| "unspecified".to_string());

                report.findings.push(Finding::new(
                RULE_CLIENT_TX_RETRY_SUSTAINED,
                SleClass::Throughput,
                Severity::Info,
                Confidence::High,
                client_subject(&mac, responses),
                format!(
                    "wireless client is pinned to a fixed AP (fixed_ap_enabled = true, \
                     fixed_ap_mac = {pinned_ap}) while sustaining weak uplink signal: median \
                     {med_sig:.1} dBm across {} clocked stat/sta observations (threshold \
                     {signal_threshold:.1} dBm). Pinning prevents the client from roaming to a \
                     closer AP if one is available",
                    sig_vals.len()
                ),
                Evidence::at("fixed_ap_enabled", "true".to_string(), "stat_sta"),
                vec![
                    Evidence::at("fixed_ap_mac", pinned_ap.clone(), "stat_sta"),
                    Evidence::at(
                        "median_signal (AP uplink)",
                        format!("{med_sig:.1} dBm ({} clocked samples)", sig_vals.len()),
                        "stat_sta",
                    ),
                    Evidence::at(
                        "threshold in force (thresholds.client_signal_dbm)",
                        format!("{signal_threshold:.1} dBm"),
                        "config",
                    ),
                ],
                format!(
                    "disable fixed_ap_enabled on this client (currently pinned to {pinned_ap}) and \
                     check whether it roams to a closer AP with higher signal and lower TX \
                     retries; if no other AP offers stronger signal, the pin is not causing the \
                     weak link"
                ),
            ));
            }
        }

        if evaluated_any {
            report
                .rules_evaluated
                .insert(RULE_CLIENT_TX_RETRY_SUSTAINED);
        }
    }
}
