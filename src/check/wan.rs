//! WAN and site-subsystem health rules over `stat/health` snapshots and
//! `events/all.jsonl` WAN/ISP outage events.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::fields::health;

use super::{
    CheckReport, Confidence, Cotemporal, Evidence, Finding, Indeterminate, Severity, SleClass,
    Subject, resolve_cotemporal,
};

pub const RULE_WAN_HEALTH: &str = "wan.health_degraded";

#[derive(Clone)]
struct HealthObs {
    summary: crate::fields::HealthSummary,
}

impl PartialEq for HealthObs {
    fn eq(&self, other: &Self) -> bool {
        self.summary.wan_status == other.summary.wan_status
            && self
                .summary
                .wan_availability_pct
                .map(|p| p.value().to_bits())
                == other
                    .summary
                    .wan_availability_pct
                    .map(|p| p.value().to_bits())
            && self.summary.www_latency_ms.map(f64::to_bits)
                == other.summary.www_latency_ms.map(f64::to_bits)
            && self.summary.www_drops == other.summary.www_drops
            && self.summary.wan_num_disconnected == other.summary.wan_num_disconnected
            && self.summary.wlan_num_disconnected == other.summary.wlan_num_disconnected
            && self.summary.lan_num_disconnected == other.summary.lan_num_disconnected
    }
}

#[derive(Default)]
pub(super) struct WanHealthAcc {
    clocked_map: BTreeMap<u64, Cotemporal<HealthObs>>,
}

impl WanHealthAcc {
    pub(super) fn push(&mut self, ts_ms: u64, summary: crate::fields::HealthSummary) {
        Cotemporal::push(&mut self.clocked_map, ts_ms, HealthObs { summary });
    }

    pub(super) fn finish(
        self,
        newest: Option<(&str, &serde_json::Map<String, serde_json::Value>)>,
        ruleset: &crate::ruleset::Ruleset,
        report: &mut CheckReport,
    ) {
        let lat_thresh = ruleset.thresholds.wan_latency_ms();
        let Some((newest_stamp, newest_responses)) = newest else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WAN_HEALTH,
                subject: Some(Subject::Site {
                    scope: "wan".to_string(),
                }),
                reason: "no snapshots in this log — WAN and site subsystem health unknowable"
                    .to_string(),
            });
            return;
        };
        let Some(latest_summary) = health(newest_responses) else {
            report.indeterminate.push(Indeterminate {
                rule: RULE_WAN_HEALTH,
                subject: Some(Subject::Site {
                    scope: "wan".to_string(),
                }),
                reason: format!(
                    "newest snapshot ({newest_stamp}) carries no usable stat/health data — current \
                     WAN and site subsystem health is unobserved (refusing to treat an older \
                     snapshot as current)"
                ),
            });
            return;
        };
        let latest_stamp = newest_stamp;
        let latest = HealthObs {
            summary: latest_summary,
        };

        report.rules_evaluated.insert(RULE_WAN_HEALTH);

        let (resolved, conflicts) = resolve_cotemporal(self.clocked_map);

        let mut triggers = Vec::new();
        let mut rest = Vec::new();

        // (a) newest wan_status != "ok"
        if let Some(status) = latest.summary.wan_status.as_deref()
            && !status.eq_ignore_ascii_case("ok")
        {
            triggers.push(format!("wan subsystem status is `{status}` (not `ok`)"));
            rest.push(Evidence::at("wan.status", status, "stat_health"));
        }

        // (b) newest wan_availability_pct < 99.9
        if let Some(avail) = latest.summary.wan_availability_pct {
            let v = avail.value();
            if v.is_finite() && v < 99.9 {
                triggers.push(format!("wan uptime/availability {v:.2}% < 99.9%"));
                rest.push(Evidence::at(
                    "wan availability",
                    format!("{v:.2}%"),
                    "stat_health",
                ));
            }
        }

        // (c) www_latency_ms >= threshold across the 3 newest consecutive resolved
        //     clocked observations carrying www_latency_ms, OR >= 2x on newest.
        let lat_obs: Vec<f64> = resolved
            .iter()
            .filter_map(|(_, o)| o.summary.www_latency_ms.filter(|l| l.is_finite()))
            .collect();
        let newest_3_consec_high = lat_obs.len() >= 3
            && lat_obs[lat_obs.len() - 3..]
                .iter()
                .all(|&l| l >= lat_thresh);
        let newest_lat_spike = latest
            .summary
            .www_latency_ms
            .filter(|l| l.is_finite() && *l >= 2.0 * lat_thresh);
        if newest_3_consec_high {
            let tail = &lat_obs[lat_obs.len() - 3..];
            triggers.push(format!(
                "www latency >= {lat_thresh:.1} ms across the 3 newest consecutive clocked \
             snapshot(s) ({:.1}, {:.1}, {:.1} ms)",
                tail[0], tail[1], tail[2]
            ));
            rest.push(Evidence::at(
                "www.latency sustained",
                format!(
                    "3 newest consecutive clocked snapshot(s) >= {lat_thresh:.1} ms ({:.1}, {:.1}, \
                 {:.1} ms; thresholds.wan_latency_ms)",
                    tail[0], tail[1], tail[2]
                ),
                "stat_health",
            ));
        } else if let Some(lat) = newest_lat_spike {
            triggers.push(format!(
                "newest www latency {lat:.1} ms >= 2x threshold ({:.1} ms)",
                2.0 * lat_thresh
            ));
            rest.push(Evidence::at(
                "www.latency spike",
                format!("{lat:.1} ms (threshold={lat_thresh:.1} ms)"),
                "stat_health",
            ));
        }

        // (d) positive www_drops delta >= 3 across clocked snapshots
        let mut total_drops_delta = 0u64;
        for pair in resolved.windows(2) {
            let (_, prev) = &pair[0];
            let (_, cur) = &pair[1];
            if let (Some(p), Some(c)) = (prev.summary.www_drops, cur.summary.www_drops)
                && c > p
            {
                total_drops_delta = total_drops_delta.saturating_add(c - p);
            }
        }
        if total_drops_delta >= 3 {
            triggers.push(format!(
                "www_drops climbed by +{total_drops_delta} across clocked snapshots"
            ));
            rest.push(Evidence::at(
                "www.drops delta",
                format!("+{total_drops_delta}"),
                "stat_health",
            ));
        }

        // (e) newest wlan/lan/wan num_disconnected > 0 (preserve absence: never coalesce None -> 0!)
        let disc_wan = latest.summary.wan_num_disconnected;
        let disc_lan = latest.summary.lan_num_disconnected;
        let disc_wlan = latest.summary.wlan_num_disconnected;
        if disc_wan.is_some_and(|n| n > 0)
            || disc_lan.is_some_and(|n| n > 0)
            || disc_wlan.is_some_and(|n| n > 0)
        {
            let fmt_opt =
                |v: Option<u64>| v.map_or_else(|| "absent".to_string(), |n| n.to_string());
            let desc = format!(
                "wan={}, lan={}, wlan={}",
                fmt_opt(disc_wan),
                fmt_opt(disc_lan),
                fmt_opt(disc_wlan)
            );
            triggers.push(format!("disconnected subsystem device(s): {desc}"));
            rest.push(Evidence::at("num_disconnected", desc, "stat_health"));
        }

        if triggers.is_empty() {
            return;
        }

        rest.push(Evidence::at(
            "latest snapshot",
            latest_stamp.to_string(),
            "stat_health",
        ));
        rest.push(Evidence::at(
            "threshold in force (thresholds.wan_latency_ms)",
            format!("{lat_thresh:.1} ms"),
            "config",
        ));
        if let (Some((first_ts, _)), Some((last_ts, _))) = (resolved.first(), resolved.last())
            && resolved.len() >= 2
        {
            rest.push(Evidence::at(
                "window span",
                format!(
                    "{} .. {} ({} clocked snapshots)",
                    crate::quiet::fmt_utc_ms_exact(*first_ts),
                    crate::quiet::fmt_utc_ms_exact(*last_ts),
                    resolved.len()
                ),
                "stat_health",
            ));
        }
        if conflicts > 0 {
            rest.push(Evidence::at(
            "co-temporal conflicts dropped",
            format!(
                "{conflicts} timestamp(s) had conflicting co-temporal stat/health observations and \
                 were dropped as unorderable"
            ),
            "series",
        ));
        }

        let summary_triggers = triggers.join("; ");
        report.findings.push(Finding::new(
        RULE_WAN_HEALTH,
        SleClass::ApHealth,
        Severity::Warn,
        Confidence::High,
        Subject::Site {
            scope: "wan".to_string(),
        },
        format!(
            "WAN or site subsystem health degraded: {summary_triggers}. Controller `stat/health` \
             reflects gateway probes to vendor echo targets plus adopted-device liveness, so \
             high latency or drops can originate in the ISP, modem/ONT, local gateway WAN port, \
             or the probe target itself"
        ),
        Evidence::at("wan health trigger(s)", summary_triggers, "stat_health"),
        rest,
        "run an independent wired ping/traceroute from a LAN host to multiple external targets \
         and inspect the ISP modem/ONT link status — if external wired connectivity is clean \
         while `stat/health` reports latency or drops, the issue is confined to the controller's \
         echo-server probe path rather than client internet access"
            .to_string(),
    ));
    }
}

/// Event-stream half of `wan.health_degraded`: flags `NETWORK_WAN_FAILED*`
/// (>= 1) or `ISP_PACKET_LOSS*` (>= 2) events in `events/all.jsonl`.
pub fn wan_event_health(
    report: &mut CheckReport,
    events: Option<&crate::events::FilteredEventStream>,
) {
    let Some(stream) = events else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_WAN_HEALTH,
            subject: Some(Subject::Site {
                scope: "events".to_string(),
            }),
            reason: "events/all.jsonl is absent or unreadable — WAN failure and ISP packet-loss \
                     event history unknowable (absent, not clean)"
                .to_string(),
        });
        return;
    };

    report.rules_evaluated.insert(RULE_WAN_HEALTH);

    struct WanHit {
        ts_ms: u64,
        id: String,
        key: String,
    }

    let mut wan_failed: Vec<WanHit> = Vec::new();
    let mut isp_loss: Vec<WanHit> = Vec::new();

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
        if upper.starts_with("NETWORK_WAN_FAILED") {
            wan_failed.push(WanHit {
                ts_ms: *ts_ms,
                id: id.clone(),
                key: key.to_string(),
            });
        } else if upper.starts_with("ISP_PACKET_LOSS") {
            isp_loss.push(WanHit {
                ts_ms: *ts_ms,
                id: id.clone(),
                key: key.to_string(),
            });
        }
    }

    if wan_failed.is_empty() && isp_loss.len() < 2 {
        return;
    }

    wan_failed.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
    isp_loss.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));

    let all_ts_min = wan_failed
        .first()
        .map(|h| h.ts_ms)
        .into_iter()
        .chain(isp_loss.first().map(|h| h.ts_ms))
        .min()
        .unwrap_or(0);
    let all_ts_max = wan_failed
        .last()
        .map(|h| h.ts_ms)
        .into_iter()
        .chain(isp_loss.last().map(|h| h.ts_ms))
        .max()
        .unwrap_or(0);

    let distinct_keys: BTreeSet<&str> = wan_failed
        .iter()
        .chain(isp_loss.iter())
        .map(|h| h.key.as_str())
        .collect();
    let keys_joined: String = distinct_keys.into_iter().collect::<Vec<_>>().join(", ");

    let mut parts = Vec::new();
    if !wan_failed.is_empty() {
        parts.push(format!("{} NETWORK_WAN_FAILED event(s)", wan_failed.len()));
    }
    if isp_loss.len() >= 2 {
        parts.push(format!("{} ISP_PACKET_LOSS event(s)", isp_loss.len()));
    }
    let summary_counts = parts.join(", ");

    let mut rest = vec![
        Evidence::at(
            "window span",
            format!(
                "{} .. {}",
                crate::quiet::fmt_utc_ms(all_ts_min),
                crate::quiet::fmt_utc_ms(all_ts_max)
            ),
            "events/all.jsonl",
        ),
        Evidence::at("event keys", keys_joined, "events/all.jsonl"),
    ];
    let degraded_stream = stream.gaps > 0 || stream.anomalies > 0;
    let (severity, confidence) = if degraded_stream {
        (Severity::Info, Confidence::Medium)
    } else {
        (Severity::Warn, Confidence::High)
    };
    if degraded_stream {
        rest.push(Evidence::at(
            "event stream integrity",
            format!(
                "stream had {} gap(s) and {} malformed line(s) — severity capped at Info/Medium",
                stream.gaps, stream.anomalies
            ),
            "events/all.jsonl",
        ));
    }

    report.findings.push(Finding::new(
        RULE_WAN_HEALTH,
        SleClass::ApHealth,
        severity,
        confidence,
        Subject::Site {
            scope: "wan".to_string(),
        },
        format!(
            "WAN outage or ISP packet-loss events recorded: {summary_counts}. Event testimony \
             records what the gateway's WAN monitor declared; correlate against `stat/health` \
             snapshots and independent wired tests to separate ISP outages from echo-probe \
             false alarms"
        ),
        Evidence::at("wan event counts", summary_counts, "events/all.jsonl"),
        rest,
        "correlate event timestamps against ISP modem/ONT logs and independent wired ping tests — \
         if wired LAN clients experienced no interruption during these events, the gateway's \
         upstream echo target rather than the ISP link may have been unreachable"
            .to_string(),
    ));
}
