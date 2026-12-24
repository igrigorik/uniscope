//! Roaming measurement and event rules: historical alternate-AP signal
//! candidates, ping-pong oscillation detection, and sticky/degraded roam
//! transitions.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use super::{
    CheckReport, Confidence, Evidence, Finding, Indeterminate, RULE_ROAMING_ALTERNATE_AP, Severity,
    SleClass, Subject, TimestampTies, client_subject, confirmed_wired_only_clients, exact_median,
    format_ap_label, non_blank_subjects, normalize_mac_key,
};

pub const RULE_ROAMING_CLIENT_PING_PONG: &str = "roaming.client_ping_pong";
pub const RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED: &str = "roaming.client_roam_sticky_or_degraded";

/// Historical AP-side signal differences that are worth a controlled walk test.
///
/// This is deliberately a candidate generator, not a sticky-client classifier.
/// Different observer APs heard the client at different times and potentially
/// different positions, and the client's own downlink view is absent. The rule
/// can narrow a review list; it cannot choose an AP or claim the client should
/// have roamed (I30).
pub(super) fn rule_roaming_alternate_ap(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    history: &[crate::series::SeriesInput],
    report: &mut CheckReport,
) {
    let weak_gate = ruleset.thresholds.roaming_weak_signal_dbm();
    let delta_gate = ruleset.thresholds.roaming_signal_delta_db();
    let spec = &crate::series::AP_SIGNAL_SPEC;
    let clockless = history
        .iter()
        .filter(|input| input.collected_at_ms.is_none())
        .count();
    let clocked_history: Vec<_> = history
        .iter()
        .copied()
        .filter(|input| input.collected_at_ms.is_some())
        .collect();
    let index = crate::series::SeriesIndex::new(&clocked_history, spec);
    let all_subjects = non_blank_subjects(index.subjects());
    if all_subjects.is_empty() {
        let (mut failed, mut absent, mut empty, mut malformed, mut unidentified) = (0, 0, 0, 0, 0);
        for input in &clocked_history {
            match input.responses.get(spec.surface) {
                None if input.fetches.iter().any(|fetch| {
                    fetch.endpoint == spec.surface
                        && matches!(fetch.outcome, crate::log::FetchOutcome::Failed { .. })
                }) =>
                {
                    failed += 1;
                }
                None => absent += 1,
                Some(body) => match body.get("data").and_then(Value::as_array) {
                    None => malformed += 1,
                    Some(rows) if rows.is_empty() => empty += 1,
                    Some(_) => unidentified += 1,
                },
            }
        }
        let reason = format!(
            "no usable client MAC was observed across {} readable clocked snapshot(s): {failed} \
             had a failed stat/sta fetch; {absent} had no stat/sta surface or failure record; \
             {empty} returned an observed empty row set; {malformed} carried a malformed stat/sta \
             body; {unidentified} carried non-empty rows without a non-blank client identity. \
             Each category is unassessable, not quiet. {clockless} additional readable snapshot(s) \
             had no body clock and stayed outside this rule's time axis",
            clocked_history.len()
        );
        report.indeterminate.push(Indeterminate {
            rule: RULE_ROAMING_ALTERNATE_AP,
            subject: Some(Subject::Site {
                scope: "roaming".to_string(),
            }),
            reason,
        });
        return;
    }

    let wired_only = confirmed_wired_only_clients(history);
    let subjects: Vec<&str> = all_subjects
        .into_iter()
        .filter(|mac| !wired_only.contains(&normalize_mac_key(mac)))
        .collect();
    if subjects.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_ROAMING_ALTERNATE_AP,
            subject: Some(Subject::Site {
                scope: "roaming".to_string(),
            }),
            reason: "stat/sta carried only wired clients — no wireless clients observed; absent, \
                     not clean"
                .to_string(),
        });
        return;
    }

    report.rules_evaluated.insert(RULE_ROAMING_ALTERNATE_AP);
    let mut zero_usable = 0usize;
    let mut one_observer = 0usize;
    for mac in subjects {
        let series = index.build(mac);
        let by_observer = crate::series::measure_by_observer(&series);
        match by_observer.len() {
            0 => {
                zero_usable += 1;
                continue;
            }
            1 => {
                one_observer += 1;
                continue;
            }
            _ => {}
        }

        let lowest = by_observer
            .values()
            .map(|measured| measured.median)
            .min_by(f64::total_cmp)
            .expect("two observer summaries have a minimum");
        let highest = by_observer
            .values()
            .map(|measured| measured.median)
            .max_by(f64::total_cmp)
            .expect("two observer summaries have a maximum");
        let gap = highest - lowest;
        if lowest > weak_gate || gap < delta_gate {
            // A completed no-match for THIS narrow predicate only. It says
            // nothing about Roaming health outside these two review-list gates.
            continue;
        }

        let weak: Vec<&str> = by_observer
            .iter()
            .filter(|(_, measured)| measured.median.total_cmp(&lowest).is_eq())
            .map(|(observer, _)| observer.as_str())
            .collect();
        let strong: Vec<&str> = by_observer
            .iter()
            .filter(|(_, measured)| measured.median.total_cmp(&highest).is_eq())
            .map(|(observer, _)| observer.as_str())
            .collect();
        let weak_list = format!("[{}]", weak.join(", "));
        let strong_list = format!("[{}]", strong.join(", "));

        let mut evidence = Vec::new();
        for (side, observers) in [("weak", &weak), ("strong", &strong)] {
            for observer in observers {
                let measured = &by_observer[*observer];
                evidence.push(Evidence::at(
                    format!("{side} AP {observer}"),
                    format!(
                        "median {:.1} dBm; {} sample(s); {} .. {}; {} supplying snapshot(s); \
                         snapshot-sampled AP-side uplink",
                        measured.median,
                        measured.n,
                        crate::quiet::fmt_utc_ms_exact(measured.first_at_ms),
                        crate::quiet::fmt_utc_ms_exact(measured.last_at_ms),
                        measured.corpus.len(),
                    ),
                    "stat_sta",
                ));
            }
        }
        evidence.push(Evidence::at(
            "thresholds in force (thresholds.roaming_weak_signal_dbm / \
             .roaming_signal_delta_db)",
            format!(
                "{weak_gate:.1} dBm / {delta_gate:.1} dB; Assumed review-list policy, not physical \
                 constants"
            ),
            "config",
        ));
        evidence.push(Evidence::at(
            "observer versus provenance",
            "`ap_mac` is the physical AP observer; each point separately names the snapshot that \
             supplied it. Neither axis is a client-side measurement",
            "series",
        ));
        evidence.push(Evidence::at(
            "unresolved confound",
            "the APs heard this client at different times and potentially different positions. \
             The client may have walked; AP receive-chain differences and changing client transmit \
             behaviour also remain unresolved. This does not establish simultaneous alternate-AP \
             availability, does not establish user impact, and is not a sticky-client verdict",
            "reasoned",
        ));

        let mut evidence_iter = evidence.into_iter();
        let evidence_first = evidence_iter
            .next()
            .expect("roaming finding always pushes observer and confound evidence");
        let evidence_rest: Vec<Evidence> = evidence_iter.collect();
        report.findings.push(Finding::new(
            RULE_ROAMING_ALTERNATE_AP,
            SleClass::Roaming,
            Severity::Info,
            Confidence::Low,
            client_subject(mac, responses),
            format!(
                "historical AP-side signal candidate: weakest median {lowest:.1} dBm on \
                 {weak_list}; strongest median {highest:.1} dBm on {strong_list}; gap {gap:.1} dB. \
                 The samples were taken at different times and potentially different positions; \
                 the client may have walked. This does not establish simultaneous alternate-AP \
                 availability, does not establish user impact, and is not a sticky-client verdict"
            ),
            evidence_first,
            evidence_rest,
            format!(
                "at a marked location, keep the client stationary and collect while it associates \
                 with the weak and alternate AP observers. If the AP-side gap does not reproduce \
                 at or above {delta_gate:.1} dB, this historical candidate is refuted. If it does \
                 reproduce, it remains an uplink candidate: without client-side downlink evidence \
                 the test still cannot prove what the client heard or that it should roam"
            ),
        ));
    }

    if zero_usable > 0 || one_observer > 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_ROAMING_ALTERNATE_AP,
            subject: Some(Subject::Site {
                scope: "roaming".to_string(),
            }),
            reason: format!(
                "{} client history(s) are unassessable for historical alternate-AP comparison: \
                 {zero_usable} client(s) had zero usable AP-attributed signal points; \
                 {one_observer} client(s) had exactly one AP observer. Missing history is absent \
                 evidence, not clean Roaming",
                zero_usable + one_observer
            ),
        });
    }
}

fn parse_signal_param(params: &Value, key: &str) -> Option<f64> {
    let val = params.get(key)?.get("name")?;
    let parsed = if let Some(n) = val.as_f64() {
        Some(n)
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<f64>().ok()
    } else {
        None
    };
    parsed.filter(|v| v.is_finite())
}

/// Longitudinal roaming analytics over pre-filtered `CLIENT_ROAMED_2` events
/// from `events/all.jsonl`, evaluating both `roaming.client_ping_pong` and
/// `roaming.client_roam_sticky_or_degraded` in a single pass.
pub fn roaming_event_rules(
    report: &mut CheckReport,
    events: Option<&crate::events::FilteredEventStream>,
    ruleset: &crate::ruleset::Ruleset,
    client_names: &BTreeMap<String, String>,
    device_names: &BTreeMap<String, String>,
) {
    let Some(stream) = events else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_ROAMING_CLIENT_PING_PONG,
            subject: Some(Subject::Site {
                scope: "events".to_string(),
            }),
            reason: "events/all.jsonl is absent or unreadable — roaming ping-pong history \
                     unknowable (absent, not clean)"
                .to_string(),
        });
        report.indeterminate.push(Indeterminate {
            rule: RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED,
            subject: Some(Subject::Site {
                scope: "events".to_string(),
            }),
            reason: "events/all.jsonl is absent or unreadable — roaming signal-transition \
                     history unknowable (absent, not clean)"
                .to_string(),
        });
        return;
    };

    const ONE_HOUR_MS: u64 = 3_600_000;
    let ping_pong_threshold = ruleset.thresholds.roam_ping_pong_count();
    let degraded_stream = stream.gaps > 0 || stream.anomalies > 0;

    struct RoamEvent {
        ts_ms: u64,
        id: String,
        from_mac: String,
        to_mac: String,
        prev_sig: Option<f64>,
        new_sig: Option<f64>,
    }

    let mut by_client: BTreeMap<String, Vec<RoamEvent>> = BTreeMap::new();
    let mut fallback_client_names: BTreeMap<String, String> = BTreeMap::new();
    let mut total_signal_paired_roams: usize = 0;

    for line in &stream.events {
        let crate::events::StreamLine::Event {
            id, ts_ms, record, ..
        } = line
        else {
            continue;
        };
        if record.get("key").and_then(Value::as_str) != Some("CLIENT_ROAMED_2") {
            continue;
        }
        let Some(params) = record.get("parameters") else {
            continue;
        };
        let Some(raw_client) = params
            .get("CLIENT")
            .and_then(|c| c.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(raw_from) = params
            .get("DEVICE_FROM")
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(raw_to) = params
            .get("DEVICE_TO")
            .and_then(|d| d.get("id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };

        let client_mac = normalize_mac_key(raw_client);
        let from_mac = normalize_mac_key(raw_from);
        let to_mac = normalize_mac_key(raw_to);

        // Ignore same-AP band/channel shifts; ping-pong and cross-AP roam
        // quality evaluate AP-to-AP transitions only.
        if from_mac == to_mac {
            continue;
        }

        if let Some(name) = params
            .get("CLIENT")
            .and_then(|c| c.get("name"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            fallback_client_names
                .entry(client_mac.clone())
                .or_insert_with(|| name.to_string());
        }

        let prev_sig = parse_signal_param(params, "PREVIOUS_SIGNAL_STRENGTH");
        let new_sig = parse_signal_param(params, "SIGNAL_STRENGTH");
        if prev_sig.is_some() && new_sig.is_some() {
            total_signal_paired_roams += 1;
        }

        by_client.entry(client_mac).or_default().push(RoamEvent {
            ts_ms: *ts_ms,
            id: id.clone(),
            from_mac,
            to_mac,
            prev_sig,
            new_sig,
        });
    }

    report.rules_evaluated.insert(RULE_ROAMING_CLIENT_PING_PONG);

    for (client_mac, roams) in &mut by_client {
        // The id breaks ties only so the output is deterministic. `ties`
        // keeps that arbitrary order from being read as chronology.
        roams.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
        let ties = TimestampTies::of(&roams.iter().map(|r| r.ts_ms).collect::<Vec<_>>());
        let subject_name = client_names
            .get(client_mac)
            .or_else(|| fallback_client_names.get(client_mac))
            .cloned();

        // 1. roaming.client_ping_pong: walk the client's complete ordered
        //    cross-AP roam sequence (never pre-filtering to {A, B}). Record a
        //    reversal for unordered pair {A, B} ONLY when roam i (A -> B) is
        //    immediately followed by roam i+1 (B -> A, no intervening AP C)
        //    within the 1-hour sliding window.
        struct ImmediateReversal {
            first_idx: usize,
            second_idx: usize,
            start_ts: u64,
            end_ts: u64,
        }
        let mut total_roams_by_pair: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for roam in roams.iter() {
            let pair = if roam.from_mac < roam.to_mac {
                (roam.from_mac.as_str(), roam.to_mac.as_str())
            } else {
                (roam.to_mac.as_str(), roam.from_mac.as_str())
            };
            *total_roams_by_pair.entry(pair).or_insert(0) += 1;
        }

        let mut revs_by_pair: BTreeMap<(&str, &str), Vec<ImmediateReversal>> = BTreeMap::new();
        for i in 0..roams.len().saturating_sub(1) {
            if !ties.ordered(i) {
                continue;
            }
            let cur = &roams[i];
            let next = &roams[i + 1];
            if cur.from_mac == next.to_mac && cur.to_mac == next.from_mac {
                let start_ts = cur.ts_ms;
                let end_ts = next.ts_ms;
                if end_ts.saturating_sub(start_ts) <= ONE_HOUR_MS {
                    let pair = if cur.from_mac < cur.to_mac {
                        (cur.from_mac.as_str(), cur.to_mac.as_str())
                    } else {
                        (cur.to_mac.as_str(), cur.from_mac.as_str())
                    };
                    revs_by_pair
                        .entry(pair)
                        .or_default()
                        .push(ImmediateReversal {
                            first_idx: i,
                            second_idx: i + 1,
                            start_ts,
                            end_ts,
                        });
                }
            }
        }

        // The most alternations counted for any AP pair, and whether that
        // was enough to report. Both feed the tie check after the loop.
        let mut most_counted: u64 = 0;
        let mut reported = false;
        for ((ap_a, ap_b), revs) in revs_by_pair {
            let mut best_alt: u64 = 0;
            let mut best_range: Option<(usize, usize)> = None;
            let mut lo = 0usize;

            for hi in 0..revs.len() {
                while lo < hi && revs[hi].end_ts.saturating_sub(revs[lo].start_ts) > ONE_HOUR_MS {
                    lo += 1;
                }
                let alt_in_win = (hi - lo + 1) as u64;
                if alt_in_win > best_alt {
                    best_alt = alt_in_win;
                    best_range = Some((lo, hi));
                }
            }

            most_counted = most_counted.max(best_alt);
            if best_alt < ping_pong_threshold {
                continue;
            }
            reported = true;

            let (best_lo, best_hi) = best_range.expect("best_alt >= 2 implies non-empty range");
            let win_start = revs[best_lo].start_ts;
            let win_end = revs[best_hi].end_ts;

            // Compute median prev_sig and new_sig strictly from the peak 1-hour
            // episode's own roams (deduplicated by roam index), never historical
            // roams outside the peak episode.
            let mut episode_indices: BTreeSet<usize> = BTreeSet::new();
            for rev in &revs[best_lo..=best_hi] {
                episode_indices.insert(rev.first_idx);
                episode_indices.insert(rev.second_idx);
            }
            let prev_sigs: Vec<f64> = episode_indices
                .iter()
                .filter_map(|&idx| roams[idx].prev_sig)
                .collect();
            let new_sigs: Vec<f64> = episode_indices
                .iter()
                .filter_map(|&idx| roams[idx].new_sig)
                .collect();
            let med_prev = (!prev_sigs.is_empty()).then(|| exact_median(&prev_sigs));
            let med_new = (!new_sigs.is_empty()).then(|| exact_median(&new_sigs));

            let rssi_summary = match (med_prev, med_new) {
                (Some(p), Some(n)) => {
                    let regime = if p <= -75.0 && n <= -75.0 {
                        "weak cell-edge flap"
                    } else if p >= -68.0 && n >= -68.0 {
                        "hot-cell overlap oscillation"
                    } else {
                        "mixed-signal boundary oscillation"
                    };
                    format!("median {p:.1} dBm -> {n:.1} dBm ({regime}; AP-side uplink RSSI)")
                }
                _ => "signal values absent on these roam events".to_string(),
            };

            let total_pair_roams = total_roams_by_pair
                .get(&(ap_a, ap_b))
                .copied()
                .unwrap_or(episode_indices.len());
            let ap_a_label = format_ap_label(ap_a, device_names);
            let ap_b_label = format_ap_label(ap_b, device_names);

            let (severity, confidence) = if degraded_stream {
                (Severity::Info, Confidence::Medium)
            } else {
                (Severity::Warn, Confidence::High)
            };

            let mut rest = vec![
                Evidence::at(
                    "ap_pair",
                    format!("{ap_a_label} <-> {ap_b_label}"),
                    "events/all",
                ),
                Evidence::at(
                    "peak 1h window",
                    format!(
                        "{} .. {} ({} roams in peak 1h episode; {total_pair_roams} total cross-AP \
                         roams on this pair)",
                        crate::quiet::fmt_utc_ms(win_start),
                        crate::quiet::fmt_utc_ms(win_end),
                        episode_indices.len()
                    ),
                    "events/all",
                ),
                Evidence::at("peak episode roam RSSI", rssi_summary.clone(), "events/all"),
                Evidence::at(
                    "threshold in force (thresholds.roam_ping_pong_count)",
                    format!("{ping_pong_threshold} alternations in 1h"),
                    "config",
                ),
            ];
            if ties.events() > 0 {
                rest.push(Evidence::at(
                    "roams left out",
                    format!(
                        "{} roam event(s) by this client share a timestamp with another; their \
                         order is unknown, so they are not counted as alternations",
                        ties.events()
                    ),
                    "events/all",
                ));
            }
            let gap_caveat = if degraded_stream {
                rest.push(Evidence::at(
                    "stream continuity caveat",
                    format!(
                        "events/all.jsonl recorded {} gap(s) and {} malformed line(s) — severity \
                         downgraded to Info/Medium because missed events may alter the full sequence",
                        stream.gaps, stream.anomalies
                    ),
                    "events/all",
                ));
                format!(
                    " Stream has {} gap(s) and {} malformed line(s), so severity/confidence are \
                     downgraded to Info/Medium.",
                    stream.gaps, stream.anomalies
                )
            } else {
                String::new()
            };

            report.findings.push(Finding::new(
                RULE_ROAMING_CLIENT_PING_PONG,
                SleClass::Roaming,
                severity,
                confidence,
                Subject::Client {
                    mac: client_mac.clone(),
                    name: subject_name.clone(),
                },
                format!(
                    "ping-pong roaming between {ap_a_label} and {ap_b_label}: {best_alt} \
                     immediate alternations within 1 hour (threshold {ping_pong_threshold}, \
                     {total_pair_roams} total cross-AP roams on this pair; {rssi_summary}). \
                     Consistent with excessive cell overlap, a weak boundary between two APs, \
                     aggressive min-RSSI/roaming assistant kicks, or a client physically pacing \
                     between rooms.{gap_caveat}"
                ),
                Evidence::at(
                    "peak_1h_alternations",
                    format!("{best_alt} (threshold {ping_pong_threshold})"),
                    "events/all",
                ),
                rest,
                format!(
                    "confirm whether this client was stationary during {} .. {}; if stationary, \
                     adjust TX power symmetry or disable min-RSSI/roaming assistant on \
                     {ap_a_label} and {ap_b_label} and verify 1-hour alternations drop below \
                     {ping_pong_threshold}",
                    crate::quiet::fmt_utc_ms(win_start),
                    crate::quiet::fmt_utc_ms(win_end)
                ),
            ));
        }

        // Tied roams were left out above. If they could have carried the
        // count over the threshold, "no finding" would be a guess.
        let possible = most_counted + ties.uncounted_pairs() as u64;
        if !reported && ties.events() > 0 && possible >= ping_pong_threshold {
            report.indeterminate.push(Indeterminate {
                rule: RULE_ROAMING_CLIENT_PING_PONG,
                subject: Some(Subject::Client {
                    mac: client_mac.clone(),
                    name: subject_name.clone(),
                }),
                reason: format!(
                    "{} cross-AP roam event(s) by this client share a timestamp with another, \
                     and the feed does not order events within a millisecond. Roams in a known \
                     order show at most {most_counted} immediate alternation(s) in any hour \
                     (threshold {ping_pong_threshold}); the tied roams could add up to {} more, \
                     so ping-pong can be neither reported nor ruled out",
                    ties.events(),
                    ties.uncounted_pairs()
                ),
            });
        }
    }

    // 2. roaming.client_roam_sticky_or_degraded: requires signal-paired cross-AP roams.
    if total_signal_paired_roams == 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED,
            subject: Some(Subject::Site {
                scope: "events".to_string(),
            }),
            reason: "events/all.jsonl carried 0 cross-AP CLIENT_ROAMED_2 events with both \
                     PREVIOUS_SIGNAL_STRENGTH and SIGNAL_STRENGTH — sticky/degraded roam quality \
                     unknowable (empty is not clean)"
                .to_string(),
        });
        return;
    }

    report
        .rules_evaluated
        .insert(RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED);

    for (client_mac, roams) in &by_client {
        let paired: Vec<(f64, f64)> = roams
            .iter()
            .filter_map(|r| Some((r.prev_sig?, r.new_sig?)))
            .collect();
        if paired.len() < 3 {
            continue;
        }
        let prev_sigs: Vec<f64> = paired.iter().map(|(p, _)| *p).collect();
        let new_sigs: Vec<f64> = paired.iter().map(|(_, n)| *n).collect();
        let med_prev = exact_median(&prev_sigs);
        let med_new = exact_median(&new_sigs);
        let degraded_count = paired.iter().filter(|(p, n)| *n <= *p - 5.0).count();
        let degraded_share = degraded_count as f64 / paired.len() as f64;

        let is_sticky = med_prev <= -78.0;
        let is_degraded = degraded_count >= 3 && degraded_share >= 0.60;
        if !is_sticky && !is_degraded {
            continue;
        }

        let trigger_desc = match (is_sticky, is_degraded) {
            (true, true) => {
                "deep sticky roam entry (median prev <= -78.0 dBm) AND majority \
                             signal-degrading roams (>= 60% and >= 3 dropping >= 5 dB)"
            }
            (true, false) => "deep sticky roam entry (median prev <= -78.0 dBm)",
            (false, true) => "majority signal-degrading roams (>= 60% and >= 3 dropping >= 5 dB)",
            (false, false) => unreachable!(),
        };

        let subject_name = client_names
            .get(client_mac)
            .or_else(|| fallback_client_names.get(client_mac))
            .cloned();

        let mut rest = vec![
            Evidence::at(
                "roam_signal_medians",
                format!(
                    "prev {med_prev:.1} dBm -> new {med_new:.1} dBm across {} cross-AP roam(s)",
                    paired.len()
                ),
                "events/all",
            ),
            Evidence::at(
                "degraded_roams",
                format!(
                    "{degraded_count} of {} ({:.0}%) dropped >= 5.0 dB",
                    paired.len(),
                    degraded_share * 100.0
                ),
                "events/all",
            ),
            Evidence::at(
                "vantage",
                "AP-side uplink RSSI as reported in CLIENT_ROAMED_2 — the client itself decides \
                 when to roam using downlink beacon RSSI, which can differ from uplink RSSI"
                    .to_string(),
                "reasoned",
            ),
        ];
        if degraded_stream {
            rest.push(Evidence::at(
                "stream continuity caveat",
                format!(
                    "events/all.jsonl recorded {} gap(s) and {} malformed line(s)",
                    stream.gaps, stream.anomalies
                ),
                "events/all",
            ));
        }

        report.findings.push(Finding::new(
            RULE_ROAMING_CLIENT_STICKY_OR_DEGRADED,
            SleClass::Roaming,
            Severity::Info,
            Confidence::Medium,
            Subject::Client {
                mac: client_mac.clone(),
                name: subject_name,
            },
            format!(
                "cross-AP roam quality indicates {trigger_desc}: median uplink RSSI moved from \
                 {med_prev:.1} dBm to {med_new:.1} dBm across {} cross-AP roams ({degraded_count} \
                 degraded by >= 5 dB, {:.0}%). Measured from AP-side uplink RSSI, not the \
                 client's own downlink view; consistent with a sticky client roaming late, a \
                 coverage hole between APs, or an AP-side BTM/min-RSSI kick onto a weaker neighbor",
                paired.len(),
                degraded_share * 100.0
            ),
            Evidence::at("trigger", trigger_desc.to_string(), "check"),
            rest,
            "correlate client-side signal/roam logs (or walk-test between the same APs) to verify \
             whether the client genuinely sees a stronger neighbor before roaming; if AP TX power \
             reduction or enabling 802.11k/v raises median pre-roam RSSI above -78 dBm and cuts \
             degraded roams below 60%, AP cell-edge tuning was the driver"
                .to_string(),
        ));
    }
}
