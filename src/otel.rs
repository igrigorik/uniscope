//! OpenTelemetry (OTLP/HTTP, JSON) export of what the log already knows.
//!
//! This module only builds payloads from typed, already-decoded data and posts
//! them; it never touches the controller. What is exported is chosen for
//! bounded cardinality and for not leaking: clients are aggregated (no MACs,
//! hostnames or IPs), event text keeps private addresses and masks public
//! ones, event `parameters` are never forwarded wholesale, and nothing from
//! `get_setting`, `rest_wlanconf` or the device key fields is read at all.

use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::check::CheckReport;
use crate::events::CollectorRun;
use crate::fields::{ClientRf, DeviceHealth, HealthSummary, Radio};

/// Where and as whom to export.
#[derive(Debug, Clone)]
pub struct Target {
    /// OTLP/HTTP base URL, e.g. `http://collector:4318`.
    pub endpoint: String,
    /// Value of the `site` resource attribute (a human label, not the
    /// controller's internal site name).
    pub site_label: String,
    /// Optional `unifi.controller` resource attribute.
    pub controller_name: Option<String>,
    /// `stream-name` header for logs (OpenObserve routes on it).
    pub log_stream: String,
}

fn attr_value(v: &Value) -> Value {
    match v {
        Value::Bool(b) => json!({ "boolValue": b }),
        Value::Number(n) if n.is_i64() || n.is_u64() => json!({ "intValue": n.to_string() }),
        Value::Number(n) => json!({ "doubleValue": n }),
        Value::String(s) => json!({ "stringValue": s }),
        other => json!({ "stringValue": other.to_string() }),
    }
}

fn attrs(pairs: &[(&str, Value)]) -> Vec<Value> {
    pairs
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| json!({ "key": k, "value": attr_value(v) }))
        .collect()
}

fn resource(target: &Target) -> Value {
    let mut pairs: Vec<(&str, Value)> = vec![
        ("service.name", json!("uniscope")),
        ("service.namespace", json!("unifi")),
        ("service.version", json!(env!("CARGO_PKG_VERSION"))),
        ("site", json!(target.site_label)),
        ("host.name", json!(hostname())),
    ];
    if let Some(c) = &target.controller_name {
        pairs.push(("unifi.controller", json!(c)));
    }
    json!({ "attributes": attrs(&pairs) })
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .unwrap_or_else(|| "unknown".to_string())
}

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

struct Metrics {
    time_nano: String,
    order: Vec<String>,
    by_name: BTreeMap<String, (String, bool, Vec<Value>)>,
}

impl Metrics {
    fn new(at_ms: u64) -> Self {
        Metrics {
            time_nano: (u128::from(at_ms) * 1_000_000).to_string(),
            order: Vec::new(),
            by_name: BTreeMap::new(),
        }
    }

    fn point(
        &mut self,
        name: &str,
        unit: &str,
        monotonic: bool,
        value: Value,
        a: &[(&str, Value)],
    ) {
        let entry = self.by_name.entry(name.to_string()).or_insert_with(|| {
            self.order.push(name.to_string());
            (unit.to_string(), monotonic, Vec::new())
        });
        let mut dp = json!({ "timeUnixNano": self.time_nano, "attributes": attrs(a) });
        if let Value::Number(n) = &value {
            if n.is_f64() {
                dp["asDouble"] = value;
            } else {
                dp["asInt"] = json!(n.to_string());
            }
        }
        entry.2.push(dp);
    }

    fn gf(&mut self, name: &str, unit: &str, v: Option<f64>, a: &[(&str, Value)]) {
        if let Some(v) = v.filter(|v| v.is_finite()) {
            self.point(name, unit, false, json!(v), a);
        }
    }

    fn gi(&mut self, name: &str, unit: &str, v: Option<u64>, a: &[(&str, Value)]) {
        if let Some(v) = v {
            self.point(name, unit, false, json!(v), a);
        }
    }

    fn counter(&mut self, name: &str, unit: &str, v: u64, a: &[(&str, Value)]) {
        self.point(name, unit, true, json!(v), a);
    }

    fn payload(self, target: &Target) -> Value {
        let metrics: Vec<Value> = self
            .order
            .iter()
            .map(|name| {
                let (unit, monotonic, pts) = &self.by_name[name];
                if *monotonic {
                    json!({"name": name, "unit": unit,
                        "sum": {"dataPoints": pts, "aggregationTemporality": 2, "isMonotonic": true}})
                } else {
                    json!({"name": name, "unit": unit, "gauge": {"dataPoints": pts}})
                }
            })
            .collect();
        json!({"resourceMetrics": [{"resource": resource(target), "scopeMetrics": [
            {"scope": {"name": "uniscope-otel", "version": "1"}, "metrics": metrics}]}]})
    }
}

/// Everything the metrics payload is built from.
pub struct MetricsInput<'a> {
    pub collected_at_ms: u64,
    pub radios: &'a [Radio],
    pub devices: &'a [DeviceHealth],
    pub clients: &'a [ClientRf],
    /// Lower-case device MAC → display name.
    pub device_names: &'a BTreeMap<String, String>,
    pub health: Option<&'a HealthSummary>,
    pub report: &'a CheckReport,
    pub runs: &'a [CollectorRun],
    pub now_ms: u64,
    pub snapshot_count: usize,
}

/// Build the OTLP metrics payload for one snapshot.
pub fn metrics_payload(input: &MetricsInput, target: &Target) -> Value {
    let mut m = Metrics::new(input.collected_at_ms);

    for r in input.radios {
        let cfg = r.config.as_ref();
        let st = r.stats.as_ref();
        let band = cfg
            .and_then(|c| c.band.clone())
            .or_else(|| st.and_then(|s| s.band.clone()));
        let a = [("ap", json!(r.device.name)), ("band", json!(band))];
        let Some(st) = st else { continue };
        m.gf(
            "unifi.radio.channel_utilization",
            "%",
            st.cu_total.map(|v| v.value()),
            &a,
        );
        m.gf(
            "unifi.radio.airtime_other",
            "%",
            st.airtime_not_self().map(|v| v.value()),
            &a,
        );
        m.gf(
            "unifi.radio.tx_retries",
            "%",
            st.tx_retries_pct.map(|v| v.value()),
            &a,
        );
        m.gf(
            "unifi.radio.satisfaction",
            "%",
            st.satisfaction.map(|v| v.value()),
            &a,
        );
        m.gi("unifi.radio.clients", "{clients}", st.num_sta, &a);
        m.gf(
            "unifi.radio.tx_power",
            "dBm",
            st.tx_power.map(|v| v.value()),
            &a,
        );
        m.gi(
            "unifi.radio.channel",
            "{channel}",
            st.channel.map(u64::from),
            &a,
        );
        m.gi(
            "unifi.radio.channel_width",
            "MHz",
            st.width_mhz.map(u64::from),
            &a,
        );
    }

    for d in input.devices {
        let dev = d.name.as_deref().unwrap_or("").trim().to_string();
        for p in d.ports.iter().flatten() {
            let up = p.up == Some(true);
            let (rx, tx) = (p.rx_errors.unwrap_or(0), p.tx_errors.unwrap_or(0));
            let down = p.link_down_count.unwrap_or(0);
            if !(up || down > 0 || rx > 0 || tx > 0) {
                continue; // bound cardinality: never-used, error-free ports
            }
            let a = [("device", json!(dev)), ("port", json!(p.port_idx))];
            m.gi("unifi.port.up", "1", Some(u64::from(up)), &a);
            m.gi(
                "unifi.port.speed",
                "Mbit/s",
                Some(if up { p.speed_mbps.unwrap_or(0) } else { 0 }),
                &a,
            );
            m.counter(
                "unifi.port.errors",
                "{errors}",
                rx,
                &[a[0].clone(), a[1].clone(), ("direction", json!("rx"))],
            );
            m.counter(
                "unifi.port.errors",
                "{errors}",
                tx,
                &[a[0].clone(), a[1].clone(), ("direction", json!("tx"))],
            );
            m.counter("unifi.port.link_down", "{events}", down, &a);
            m.counter(
                "unifi.port.stp_changes",
                "{events}",
                p.stp_state_changes.unwrap_or(0),
                &a,
            );
            if p.poe_enable == Some(true) && up {
                m.gf("unifi.port.poe_power", "W", p.poe_power_watts, &a);
            }
        }
    }

    // Clients: aggregates only.
    #[derive(Default)]
    struct Agg {
        n: u64,
        sig: Vec<f64>,
        ret: Vec<f64>,
    }
    let mut agg: BTreeMap<(String, String), Agg> = BTreeMap::new();
    let mut ssid: BTreeMap<String, u64> = BTreeMap::new();
    let mut wired = 0u64;
    for c in input.clients {
        if c.is_wired == Some(true) {
            wired += 1;
            continue;
        }
        let ap = c
            .ap_mac
            .as_ref()
            .and_then(|mac| input.device_names.get(mac))
            .cloned()
            .unwrap_or_default();
        let e = agg
            .entry((ap, c.band.clone().unwrap_or_default()))
            .or_default();
        e.n += 1;
        if let Some(s) = c.signal {
            e.sig.push(s.value());
        }
        if let Some(r) = c.wifi_tx_retries_pct {
            e.ret.push(r.value());
        }
        if let Some(s) = &c.essid {
            *ssid.entry(s.clone()).or_default() += 1;
        }
    }
    for ((ap, band), e) in &agg {
        let a = [("ap", json!(ap)), ("band", json!(band))];
        m.gi("unifi.clients.wireless", "{clients}", Some(e.n), &a);
        if !e.sig.is_empty() {
            let avg = e.sig.iter().sum::<f64>() / e.sig.len() as f64;
            m.gf("unifi.clients.signal_avg", "dBm", Some(avg), &a);
            m.gf(
                "unifi.clients.signal_min",
                "dBm",
                e.sig.iter().copied().reduce(f64::min),
                &a,
            );
        }
        if !e.ret.is_empty() {
            m.gf(
                "unifi.clients.tx_retries_avg",
                "%",
                Some(e.ret.iter().sum::<f64>() / e.ret.len() as f64),
                &a,
            );
        }
    }
    for (s, n) in &ssid {
        m.gi(
            "unifi.clients.by_ssid",
            "{clients}",
            Some(*n),
            &[("ssid", json!(s))],
        );
    }
    m.gi("unifi.clients.wired", "{clients}", Some(wired), &[]);

    if let Some(h) = input.health {
        let status = |s: &Option<String>| match s.as_deref() {
            Some("ok") => 0,
            Some("warning") => 1,
            Some("error") => 2,
            _ => 3,
        };
        for (sub, s) in [
            ("wan", &h.wan_status),
            ("www", &h.www_status),
            ("wlan", &h.wlan_status),
            ("lan", &h.lan_status),
        ] {
            if s.is_some() {
                m.gi(
                    "unifi.health.status",
                    "1",
                    Some(status(s)),
                    &[("subsystem", json!(sub))],
                );
            }
        }
        for (sub, adopted, disc) in [
            ("wlan", h.wlan_num_adopted, h.wlan_num_disconnected),
            ("lan", h.lan_num_adopted, h.lan_num_disconnected),
        ] {
            let a = [("subsystem", json!(sub))];
            m.gi("unifi.devices.adopted", "{devices}", adopted, &a);
            m.gi("unifi.devices.disconnected", "{devices}", disc, &a);
        }
        m.gf(
            "unifi.wan.availability",
            "%",
            h.wan_availability_pct.map(|v| v.value()),
            &[],
        );
        for mon in &h.wan_monitors {
            let a = [
                ("target", json!(mon.target)),
                ("type", json!(mon.monitor_type)),
            ];
            m.gf(
                "unifi.wan.monitor.availability",
                "%",
                mon.availability_pct.map(|v| v.value()),
                &a,
            );
            m.gf("unifi.wan.monitor.latency", "ms", mon.latency_avg_ms, &a);
        }
        m.gf("unifi.wan.latency", "ms", h.www_latency_ms, &[]);
        m.gf(
            "unifi.wan.throughput",
            "Mbit/s",
            h.www_xput_down_mbps,
            &[("direction", json!("down"))],
        );
        m.gf(
            "unifi.wan.throughput",
            "Mbit/s",
            h.www_xput_up_mbps,
            &[("direction", json!("up"))],
        );
        m.gf(
            "unifi.wan.speedtest_ping",
            "ms",
            h.www_speedtest_ping_ms,
            &[],
        );
    }

    let mut counts: BTreeMap<(String, String, String), u64> = BTreeMap::new();
    for f in &input.report.findings {
        let sev = serde_json::to_value(f.severity)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        let sle = serde_json::to_value(f.sle)
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
            .unwrap_or_default();
        *counts.entry((f.rule.to_string(), sev, sle)).or_default() += 1;
    }
    for ((rule, sev, sle), n) in &counts {
        m.gi(
            "unifi.findings",
            "{findings}",
            Some(*n),
            &[
                ("rule", json!(rule)),
                ("severity", json!(sev)),
                ("sle", json!(sle)),
            ],
        );
    }
    let mut ind: BTreeMap<&str, u64> = BTreeMap::new();
    for i in &input.report.indeterminate {
        *ind.entry(i.rule).or_default() += 1;
    }
    for (rule, n) in &ind {
        m.gi(
            "unifi.findings.indeterminate",
            "{findings}",
            Some(*n),
            &[("rule", json!(rule))],
        );
    }

    let mut modes: Vec<&str> = input.runs.iter().map(|r| r.mode.as_str()).collect();
    modes.sort_unstable();
    modes.dedup();
    for mode in modes {
        let rs: Vec<&CollectorRun> = input.runs.iter().filter(|r| r.mode == mode).collect();
        let last = rs[rs.len() - 1];
        let a = [("mode", json!(mode))];
        if let Some(ts) = last.ts_ms {
            m.gf(
                "uniscope.collector.last_run_age",
                "s",
                Some(input.now_ms.saturating_sub(ts) as f64 / 1000.0),
                &a,
            );
        }
        m.gi(
            "uniscope.collector.last_run_ok",
            "1",
            Some(u64::from(last.ok)),
            &a,
        );
        m.gi(
            "uniscope.collector.failures_recent",
            "{runs}",
            Some(rs.iter().filter(|r| !r.ok).count() as u64),
            &a,
        );
    }
    m.gi(
        "uniscope.snapshots",
        "{snapshots}",
        Some(input.snapshot_count as u64),
        &[],
    );

    m.payload(target)
}

// ---------------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------------

/// Events that are counted by nobody and drown the rest (70% of the volume).
const SKIPPED_EVENTS: &[&str] = &["CLIENT_ROAMED"];

/// Mask public IPv4 addresses; private, CGNAT and tailnet ranges are kept.
pub fn mask_public_ips(text: &str) -> String {
    fn private(o: [u32; 4]) -> bool {
        o[0] == 10
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 172 && (16..=31).contains(&o[1]))
            || (o[0] == 100 && (64..=127).contains(&o[1]))
    }
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            let mut j = i;
            while j < bytes.len() && (bytes[j].is_ascii_digit() || bytes[j] == b'.') {
                j += 1;
            }
            let mut end = j;
            while end > i && bytes[end - 1] == b'.' {
                end -= 1;
            }
            let run = &text[i..end];
            let parts: Vec<&str> = run.split('.').collect();
            let ip = parts.len() == 4
                && parts.iter().all(|p| (1..=3).contains(&p.len()))
                && (end == bytes.len() || !bytes[end].is_ascii_alphanumeric());
            if ip {
                let o: Vec<u32> = parts.iter().filter_map(|p| p.parse().ok()).collect();
                if o.len() == 4 && !private([o[0], o[1], o[2], o[3]]) {
                    out.push_str("<public-ip>");
                } else {
                    out.push_str(run);
                }
                i = end;
                continue;
            }
            out.push_str(&text[i..j]);
            i = j;
            continue;
        }
        let ch = text[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn param_name(rec: &Value, key: &str) -> Option<String> {
    rec.get("parameters")?
        .get(key)?
        .get("name")?
        .as_str()
        .map(str::to_string)
}

/// Render an event record's message template from its parameter names.
pub fn render_event(rec: &Value) -> String {
    let template = rec
        .get("message_raw")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| rec.get("title_raw").and_then(Value::as_str))
        .unwrap_or("");
    let params = rec.get("parameters");
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        };
        let key = &after[..end];
        let is_key = !key.is_empty()
            && key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        let value = params
            .filter(|_| is_key)
            .and_then(|p| p.get(key))
            .and_then(|v| v.as_object())
            .and_then(|o| {
                ["name", "hostname", "id"]
                    .iter()
                    .find_map(|k| o.get(*k).and_then(Value::as_str).filter(|s| !s.is_empty()))
            });
        match value {
            Some(v) => out.push_str(v),
            None => out.push_str(&rest[start..start + end + 2]),
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    mask_public_ips(&out)
}

/// One OTLP log record for a stored event line, or `None` when it is skipped.
pub fn log_record(ts_ms: u64, rec: &Value) -> Option<Value> {
    let event = rec.get("event").and_then(Value::as_str);
    if event.is_some_and(|e| SKIPPED_EVENTS.contains(&e)) {
        return None;
    }
    let (num, text) = match rec.get("severity").and_then(Value::as_str) {
        Some("MEDIUM") => (13, "WARN"),
        Some("HIGH") => (17, "ERROR"),
        Some("VERY_HIGH") => (21, "FATAL"),
        _ => (9, "INFO"),
    };
    let s = |k: &str| {
        rec.get(k)
            .and_then(Value::as_str)
            .map(|v| json!(v))
            .unwrap_or(Value::Null)
    };
    let p = |k: &str| param_name(rec, k).map_or(Value::Null, |v| json!(v));
    Some(json!({
        "timeUnixNano": (u128::from(ts_ms) * 1_000_000).to_string(),
        "severityNumber": num,
        "severityText": text,
        "body": {"stringValue": render_event(rec)},
        "attributes": attrs(&[
            ("unifi.event.category", s("category")),
            ("unifi.event.name", s("event")),
            ("unifi.event.title", s("title_raw")),
            ("unifi.event.id", s("id")),
            ("unifi.device", p("DEVICE")),
            ("unifi.client", p("CLIENT")),
            ("unifi.wlan", p("WLAN")),
        ]),
    }))
}

/// Wrap log records in an OTLP logs payload.
pub fn logs_payload(records: Vec<Value>, target: &Target) -> Value {
    json!({"resourceLogs": [{"resource": resource(target), "scopeLogs": [
        {"scope": {"name": "uniscope-otel", "version": "1"}, "logRecords": records}]}]})
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

/// POST one OTLP/JSON payload to the collector. The collector needs no auth
/// here; no credential is read, sent or stored by this module. The HTTP client
/// lives in `transport` (the one place allowed to speak to a network), and this
/// is its only route to anything but the controller.
pub fn post(
    target: &Target,
    path: &str,
    body: &Value,
    headers: &[(&str, &str)],
) -> Result<(), String> {
    let url = format!("{}{}", target.endpoint.trim_end_matches('/'), path);
    let bytes = serde_json::to_vec(body).map_err(|e| e.to_string())?;
    crate::transport::post_otlp_json(&url, &bytes, headers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_only_public_addresses() {
        assert_eq!(
            mask_public_ips(
                "a 10.1.2.3 b 71.46.247.101. c 192.168.2.22, d 100.81.1.2 e 172.20.0.1 f 8.8.8.8"
            ),
            "a 10.1.2.3 b <public-ip>. c 192.168.2.22, d 100.81.1.2 e 172.20.0.1 f <public-ip>"
        );
        assert_eq!(
            mask_public_ips("version 8.8.16 and 1.2.3"),
            "version 8.8.16 and 1.2.3"
        );
    }

    #[test]
    fn renders_event_templates_from_names_only() {
        let rec = json!({"event": "X", "message_raw": "{CLIENT} on {DEVICE} {UNKNOWN} from 71.46.247.101",
            "parameters": {"CLIENT": {"name": "Phone", "ip": "192.168.1.5"}, "DEVICE": {"id": "ap1"}}});
        assert_eq!(
            render_event(&rec),
            "Phone on ap1 {UNKNOWN} from <public-ip>"
        );
        let rec = json!({"event": "CLIENT_ROAMED", "message_raw": "x"});
        assert!(log_record(1, &rec).is_none());
        let rec = json!({"event": "E", "severity": "HIGH", "message_raw": "m", "parameters": {"CLIENT": {"name": "n", "ip": "1.2.3.4"}}});
        let out = log_record(5, &rec).unwrap().to_string();
        assert!(out.contains("\"ERROR\"") && !out.contains("1.2.3.4"));
    }
}
