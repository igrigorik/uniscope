//! `inspect`: read-only views over the newest snapshot's decoded L1 surfaces.
//!
//! Pure, offline, and lazy: loads ONLY the newest snapshot via
//! `SnapshotCorpus::load_newest` (which uses `SnapshotStore::open_readonly`,
//! `SnapshotStore::list()`, and immutable filename UTC second stamps), never
//! mutates the data directory, and marks absent surfaces explicitly rather than
//! conflating absence with empty (rules 3 / 3a).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use serde_json::{Value, json};
use uniscope::events::{
    EventLowerBound, EventStore, InspectedEvent, has_all_feed_on_disk, read_all_feed_since,
    summarize_all_feed,
};
use uniscope::fields::{
    ChannelSetting, ClientRf, DeviceHealth, HealthSummary, NeighborBss, PortLink, PortPeer, Radio,
    WlanConfig, canonical_band, channel_freq_range_mhz_resolved, client_display_names, clients,
    device_display_names, devices, health, neighbors, port_peers, radios, ranges_overlap, wlans,
};
use uniscope::log::{SiteLock, Snapshot, SnapshotRef, iso_stamp};
use uniscope::quiet::{fmt_utc_ms, sanitize_terminal};
use uniscope::types::Mac;

use super::corpus::SnapshotCorpus;
use super::diag;
use super::{GlobalArgs, InspectArgs, InspectView, SiteContext, parse_duration_ms};

#[derive(Debug, Clone)]
enum DeviceFilter {
    Mac(String),
    Name(String),
}

impl DeviceFilter {
    fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("--device must not be empty".to_string());
        }
        match Mac::parse(trimmed) {
            Ok(mac) => Ok(Self::Mac(mac.as_str().to_string())),
            Err(_) => Ok(Self::Name(trimmed.to_ascii_lowercase())),
        }
    }

    fn matches(&self, mac: Option<&str>, name: Option<&str>) -> bool {
        match self {
            Self::Mac(want) => mac.is_some_and(|m| m.eq_ignore_ascii_case(want)),
            Self::Name(want) => {
                mac.is_some_and(|m| m.eq_ignore_ascii_case(want))
                    || name.is_some_and(|n| n.eq_ignore_ascii_case(want))
            }
        }
    }
}

fn parse_band_filter(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ng" => Ok("ng"),
        "na" => Ok("na"),
        "6e" => Ok("6e"),
        other => Err(format!(
            "--band {other:?}: expected one of `ng`, `na`, or `6e`"
        )),
    }
}

fn band_matches(raw: Option<&str>, want: &str) -> bool {
    let Some(b) = raw else {
        return false;
    };
    match want {
        "ng" => matches!(b.to_ascii_lowercase().as_str(), "ng" | "2g" | "2.4g"),
        "na" => matches!(b.to_ascii_lowercase().as_str(), "na" | "5g"),
        "6e" => matches!(b.to_ascii_lowercase().as_str(), "6e" | "6g"),
        _ => false,
    }
}

fn wlan_matches_band(wlan: &WlanConfig, want: &str) -> bool {
    if let Some(bands) = wlan.wlan_bands.as_ref().filter(|b| !b.is_empty()) {
        return bands.iter().any(|b| band_matches(Some(b.as_str()), want));
    }
    match wlan.wlan_band.as_deref().map(str::to_ascii_lowercase) {
        Some(ref b) if b == "both" => matches!(want, "ng" | "na"),
        Some(ref b) => band_matches(Some(b.as_str()), want),
        None => false,
    }
}

fn san(s: &str) -> String {
    sanitize_terminal(s)
}

fn san_opt(s: Option<&str>) -> String {
    match s {
        Some(v) if !v.is_empty() => sanitize_terminal(v),
        _ => "-".to_string(),
    }
}

fn fmt_opt_u64(v: Option<u64>) -> String {
    v.map_or_else(|| "-".to_string(), |n| n.to_string())
}

fn fmt_opt_u32(v: Option<u32>) -> String {
    v.map_or_else(|| "-".to_string(), |n| n.to_string())
}

fn fmt_opt_u16(v: Option<u16>) -> String {
    v.map_or_else(|| "-".to_string(), |n| n.to_string())
}

fn fmt_opt_f64(v: Option<f64>, decimals: usize) -> String {
    v.map_or_else(|| "-".to_string(), |n| format!("{n:.decimals$}"))
}

fn fmt_opt_bool(v: Option<bool>) -> &'static str {
    match v {
        Some(true) => "yes",
        Some(false) => "no",
        None => "-",
    }
}

fn fmt_roam_asst(w: &WlanConfig) -> String {
    let bands = [
        (
            "ng",
            w.roaming_assistant_ng_enabled,
            w.roaming_assistant_ng_rssi,
        ),
        (
            "na",
            w.roaming_assistant_na_enabled,
            w.roaming_assistant_na_rssi,
        ),
        (
            "6e",
            w.roaming_assistant_6e_enabled,
            w.roaming_assistant_6e_rssi,
        ),
    ];
    let mut active = Vec::new();
    let mut any_explicit_false = false;
    for (band, enabled, rssi) in bands {
        match enabled {
            Some(true) => match rssi {
                Some(v) => active.push(format!("{band}:{:.0}", v.value())),
                None => active.push(format!("{band}:on")),
            },
            Some(false) => any_explicit_false = true,
            None => {}
        }
    }
    if !active.is_empty() {
        active.join(",")
    } else if any_explicit_false {
        "off".to_string()
    } else {
        "-".to_string()
    }
}

fn ambiguous_device_names(ap_names: &BTreeMap<String, String>) -> BTreeSet<String> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for name in ap_names.values() {
        *counts.entry(name.as_str()).or_insert(0) += 1;
    }
    counts
        .into_iter()
        .filter(|&(_, count)| count >= 2)
        .map(|(name, _)| name.to_string())
        .collect()
}

fn mac_last_three_octets(mac: &str) -> &str {
    let mut colons = mac.match_indices(':').map(|(idx, _)| idx);
    match colons.nth(2) {
        Some(pos) => &mac[pos + 1..],
        None => mac,
    }
}

fn format_device_label(
    mac: Option<&str>,
    name: Option<&str>,
    ambiguous: &BTreeSet<String>,
) -> String {
    match (name.filter(|s| !s.is_empty()), mac) {
        (Some(n), Some(m)) if ambiguous.contains(n) => {
            format!("{} ({})", san(n), san(mac_last_three_octets(m)))
        }
        (Some(n), _) => san(n),
        (None, Some(m)) => san(m),
        (None, None) => "-".to_string(),
    }
}

fn fmt_channel_setting(c: Option<&ChannelSetting>) -> String {
    match c {
        Some(ChannelSetting::Pinned(ch)) => ch.to_string(),
        Some(ChannelSetting::Auto) => "auto".to_string(),
        Some(ChannelSetting::Unrecognized(s)) => san(s),
        None => "-".to_string(),
    }
}

fn channel_setting_json(c: Option<&ChannelSetting>) -> Value {
    match c {
        Some(ChannelSetting::Pinned(ch)) => json!(ch),
        Some(ChannelSetting::Auto) => json!("auto"),
        Some(ChannelSetting::Unrecognized(s)) => json!(s),
        None => Value::Null,
    }
}

fn print_header(latest: &SnapshotRef, snapshot: &Snapshot, site: &str, view: InspectView) {
    // Omit a redundant second timestamp when the body clock agrees to the
    // second with the immutable filename stamp (99.9% of snapshots); surface
    // `clockless` or `clock <utc>` explicitly when absent or skewed.
    let clock_clause = match snapshot.collected_at_ms {
        None => "  ·  clockless".to_string(),
        Some(ms) if iso_stamp(ms) == latest.stamp => String::new(),
        Some(ms) => format!("  ·  clock {}", fmt_utc_ms(ms)),
    };
    println!(
        "snapshot {}  ·  {}  ·  site {}{}  ·  view: {}",
        san(&latest.stamp),
        san(&latest.integrity_hash),
        san(site),
        clock_clause,
        view.as_str(),
    );
}

/// Render an aligned plain-text table sized dynamically to `headers` and
/// `rows` (measured in Unicode scalar values via `chars().count()`), separated
/// by two spaces and never emitting trailing whitespace on the last column.
fn print_table(indent: &str, headers: &[&str], rows: &[Vec<String>]) {
    let widths: Vec<usize> = headers
        .iter()
        .enumerate()
        .map(|(c, h)| {
            rows.iter()
                .filter_map(|r| r.get(c))
                .map(|cell| cell.chars().count())
                .chain(std::iter::once(h.chars().count()))
                .max()
                .unwrap_or(0)
        })
        .collect();

    let emit_row = |cells: &[&str]| {
        let mut line = String::from(indent);
        for (c, cell) in cells.iter().enumerate() {
            if c > 0 {
                line.push_str("  ");
            }
            if c + 1 == cells.len() {
                line.push_str(cell);
            } else {
                let w = widths[c];
                line.push_str(&format!("{cell:<w$}"));
            }
        }
        println!("{}", line.trim_end());
    };

    emit_row(headers);
    for row in rows {
        let refs: Vec<&str> = row.iter().map(String::as_str).collect();
        emit_row(&refs);
    }
}

fn emit_json(payload: &Value) -> ExitCode {
    match serde_json::to_string_pretty(payload) {
        Ok(text) => {
            println!("{text}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            diag!("uniscope: rendering: {e}");
            ExitCode::from(2)
        }
    }
}

enum RenderTarget<'a> {
    Human { show_header: bool },
    JsonEmit,
    JsonCollect(&'a mut serde_json::Map<String, Value>),
}

impl RenderTarget<'_> {
    fn is_json(&self) -> bool {
        matches!(self, Self::JsonEmit | Self::JsonCollect(_))
    }

    fn show_header(&self) -> bool {
        matches!(self, Self::Human { show_header: true })
    }
}

fn finish_json(
    target: RenderTarget<'_>,
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    view: InspectView,
    surface_absent: bool,
    fields: serde_json::Map<String, Value>,
) -> ExitCode {
    match target {
        RenderTarget::JsonEmit => {
            let mut obj = base_json(latest, snapshot, site, view, surface_absent);
            obj.extend(fields);
            emit_json(&Value::Object(obj))
        }
        RenderTarget::JsonCollect(out) => {
            out.insert("surface_absent".to_string(), json!(surface_absent));
            out.extend(fields);
            ExitCode::SUCCESS
        }
        RenderTarget::Human { .. } => unreachable!("finish_json called for Human target"),
    }
}

fn base_json(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    view: InspectView,
    surface_absent: bool,
) -> serde_json::Map<String, Value> {
    let mut obj = serde_json::Map::new();
    obj.insert("schema".to_string(), json!(1));
    obj.insert("snapshot_stamp".to_string(), json!(latest.stamp));
    obj.insert("integrity_hash".to_string(), json!(latest.integrity_hash));
    obj.insert(
        "collected_at_ms".to_string(),
        json!(snapshot.collected_at_ms),
    );
    obj.insert("site".to_string(), json!(site));
    obj.insert("view".to_string(), json!(view.as_str()));
    obj.insert("surface_absent".to_string(), json!(surface_absent));
    obj
}

/// Refuse `--device` when it matches no known device in the snapshot (Rule 2a:
/// a mistyped device name or MAC must not exit 0 with `0 matching` rows, which
/// is indistinguishable from a real switch with 0 radios or an AP with 0
/// associated clients). When the device DOES exist in the snapshot, 0 matching
/// rows in the view is a genuine observation and exits 0.
fn validate_device_filter(
    view: InspectView,
    df: &DeviceFilter,
    raw_arg: &str,
    responses: &serde_json::Map<String, Value>,
) -> Result<(), ExitCode> {
    let mut known: BTreeMap<String, Option<String>> = BTreeMap::new();
    let has_stat_device = if let Some(devs) = devices(responses) {
        for d in devs {
            match known.entry(d.mac) {
                std::collections::btree_map::Entry::Vacant(e) => {
                    e.insert(d.name);
                }
                std::collections::btree_map::Entry::Occupied(mut e) => {
                    if e.get().is_none() && d.name.is_some() {
                        e.insert(d.name);
                    }
                }
            }
        }
        true
    } else {
        false
    };
    if matches!(view, InspectView::Neighbors)
        && let Some(nbs) = neighbors(responses)
    {
        for nb in nbs {
            known.entry(nb.ap_mac).or_insert(None);
        }
    }
    if matches!(view, InspectView::Clients)
        && let Some(stas) = clients(responses)
    {
        for c in stas {
            if c.is_wired == Some(true) {
                if let Some(sw_mac) = c.sw_mac.or(c.ap_mac) {
                    known.entry(sw_mac).or_insert(None);
                }
            } else if let Some(ap_mac) = c.ap_mac {
                known.entry(ap_mac).or_insert(None);
            }
        }
    }

    if known.is_empty() {
        if !has_stat_device {
            diag!(
                "uniscope: cannot filter by --device {:?}: stat_device was absent from this snapshot",
                sanitize_terminal(raw_arg)
            );
        } else {
            diag!(
                "uniscope: unknown --device {:?}: snapshot contains 0 devices in stat_device",
                sanitize_terminal(raw_arg)
            );
        }
        return Err(ExitCode::from(2));
    }

    if known
        .iter()
        .any(|(mac, name)| df.matches(Some(mac.as_str()), name.as_deref()))
    {
        return Ok(());
    }

    diag!(
        "uniscope: unknown --device {:?}; known devices in this snapshot:",
        sanitize_terminal(raw_arg)
    );
    for (mac, name) in &known {
        match name.as_deref().filter(|s| !s.is_empty()) {
            Some(n) => diag!("  {}  {}", sanitize_terminal(mac), sanitize_terminal(n)),
            None => diag!("  {}", sanitize_terminal(mac)),
        }
    }
    Err(ExitCode::from(2))
}

pub(crate) fn run(args: InspectArgs, global: GlobalArgs) -> ExitCode {
    if args.device.is_some()
        && matches!(
            args.view,
            InspectView::Wlans | InspectView::Wan | InspectView::All | InspectView::Events
        )
    {
        diag!(
            "uniscope: --device does not apply to `inspect {}` ({})",
            args.view.as_str(),
            match args.view {
                InspectView::Wlans => "WLANs are site-wide, not per-device",
                InspectView::Wan => "WAN health is gateway/site-scoped",
                InspectView::All => "`all` bundles site-wide and per-device views together",
                _ => "event stream rows span site, client, and device records",
            }
        );
        return ExitCode::from(2);
    }
    if args.band.is_some()
        && matches!(
            args.view,
            InspectView::Ports | InspectView::Wan | InspectView::All | InspectView::Events
        )
    {
        diag!(
            "uniscope: --band does not apply to `inspect {}` ({})",
            args.view.as_str(),
            match args.view {
                InspectView::Ports => "wired ports have no RF band",
                InspectView::Wan => "WAN health has no RF band",
                InspectView::All => "`all` bundles RF and non-RF views together",
                _ => "event stream rows are not band-indexed",
            }
        );
        return ExitCode::from(2);
    }
    if (args.since.is_some() || args.after_ms.is_some()) && args.view != InspectView::Events {
        diag!(
            "uniscope: --since and --after-ms apply only to `inspect events`, not `inspect {}`",
            args.view.as_str()
        );
        return ExitCode::from(2);
    }
    if args.since.is_some() && args.after_ms.is_some() {
        diag!("uniscope: pass either --since or --after-ms, not both");
        return ExitCode::from(2);
    }
    let since_ms = match args.since.as_deref() {
        None => None,
        Some(spec) => match parse_duration_ms(spec) {
            Some(ms) => Some(ms),
            None => {
                diag!(
                    "uniscope: invalid --since {:?} (expected e.g. `24h`, `7d`, `30m`)",
                    sanitize_terminal(spec)
                );
                return ExitCode::from(2);
            }
        },
    };

    let device_filter = match args.device.as_deref() {
        None => None,
        Some(raw) => match DeviceFilter::parse(raw) {
            Ok(f) => Some(f),
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        },
    };
    let band_filter = match args.band.as_deref() {
        None => None,
        Some(raw) => match parse_band_filter(raw) {
            Ok(b) => Some(b),
            Err(e) => {
                diag!("uniscope: {e}");
                return ExitCode::from(2);
            }
        },
    };

    let SiteContext { data_dir, site, .. } = match SiteContext::resolve(&global, args.cfg.config) {
        Ok(ctx) => ctx,
        Err(code) => return code,
    };

    if args.view == InspectView::Events {
        return render_events(
            &data_dir,
            &site,
            args.since.as_deref(),
            since_ms,
            args.after_ms,
            args.limit,
            args.json,
        );
    }

    let newest = match SnapshotCorpus::load_newest(&data_dir, &site) {
        Ok(n) => n,
        Err(e) => {
            diag!("uniscope: {e}");
            return ExitCode::from(2);
        }
    };
    for anomaly in &newest.anomalies {
        diag!(
            "note: {} — {}",
            sanitize_terminal(&anomaly.path.display().to_string()),
            anomaly.reason
        );
    }
    let Some((latest, snapshot)) = newest.latest else {
        diag!(
            "uniscope: no snapshots for site {site:?} under {} — run `collect --snapshot` first",
            data_dir.display()
        );
        return ExitCode::from(2);
    };
    if let (Some(df), Some(raw)) = (device_filter.as_ref(), args.device.as_deref())
        && let Err(code) = validate_device_filter(args.view, df, raw, &snapshot.responses)
    {
        return code;
    }

    let target = if args.json {
        RenderTarget::JsonEmit
    } else {
        RenderTarget::Human { show_header: true }
    };

    match args.view {
        InspectView::Radios => render_radios(
            &latest,
            &snapshot,
            &site,
            device_filter.as_ref(),
            band_filter,
            args.limit,
            target,
        ),
        InspectView::Neighbors => render_neighbors(
            &latest,
            &snapshot,
            &site,
            device_filter.as_ref(),
            band_filter,
            args.limit,
            target,
        ),
        InspectView::Wlans => {
            render_wlans(&latest, &snapshot, &site, band_filter, args.limit, target)
        }
        InspectView::Ports => render_ports(
            &latest,
            &snapshot,
            &site,
            device_filter.as_ref(),
            args.limit,
            target,
        ),
        InspectView::Clients => render_clients(
            &latest,
            &snapshot,
            &site,
            device_filter.as_ref(),
            band_filter,
            args.limit,
            target,
        ),
        InspectView::Wan => render_wan(&latest, &snapshot, &site, args.limit, target),
        InspectView::All => render_all(&latest, &snapshot, &site, args.limit, args.json),
        InspectView::Events => unreachable!("handled above"),
    }
}

// ---------------------------------------------------------------------------
// View 1: radios
// ---------------------------------------------------------------------------

fn render_radios(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    device_filter: Option<&DeviceFilter>,
    band_filter: Option<&str>,
    limit: Option<usize>,
    target: RenderTarget<'_>,
) -> ExitCode {
    let Some(mut rows) = radios(&snapshot.responses) else {
        if target.is_json() {
            let mut fields = serde_json::Map::new();
            fields.insert("total_rows".to_string(), json!(0));
            fields.insert("rows".to_string(), json!([]));
            return finish_json(
                target,
                latest,
                snapshot,
                site,
                InspectView::Radios,
                true,
                fields,
            );
        }
        if target.show_header() {
            print_header(latest, snapshot, site, InspectView::Radios);
        }
        println!("surface absent: stat_device was not present in this snapshot");
        return ExitCode::SUCCESS;
    };

    rows.retain(|r| {
        if let Some(df) = device_filter
            && !df.matches(Some(r.device.mac.as_str()), r.device.name.as_deref())
        {
            return false;
        }
        if let Some(bf) = band_filter {
            let b = r
                .config
                .as_ref()
                .and_then(|c| c.band.as_deref())
                .or_else(|| r.stats.as_ref().and_then(|s| s.band.as_deref()));
            if !band_matches(b, bf) {
                return false;
            }
        }
        true
    });

    rows.sort_by(|a, b| {
        let a_band = a
            .config
            .as_ref()
            .and_then(|c| c.band.as_deref())
            .or_else(|| a.stats.as_ref().and_then(|s| s.band.as_deref()));
        let b_band = b
            .config
            .as_ref()
            .and_then(|c| c.band.as_deref())
            .or_else(|| b.stats.as_ref().and_then(|s| s.band.as_deref()));
        let a_rname = a
            .config
            .as_ref()
            .and_then(|c| c.name.as_deref())
            .or_else(|| a.stats.as_ref().and_then(|s| s.name.as_deref()));
        let b_rname = b
            .config
            .as_ref()
            .and_then(|c| c.name.as_deref())
            .or_else(|| b.stats.as_ref().and_then(|s| s.name.as_deref()));
        a.device
            .name
            .cmp(&b.device.name)
            .then_with(|| a.device.mac.cmp(&b.device.mac))
            .then_with(|| a_band.cmp(&b_band))
            .then_with(|| a_rname.cmp(&b_rname))
    });

    let total_rows = rows.len();
    let shown: &[Radio] = match limit {
        Some(n) => &rows[..rows.len().min(n)],
        None => &rows,
    };

    if target.is_json() {
        let json_rows: Vec<Value> = shown
            .iter()
            .map(|r| {
                let cfg = r.config.as_ref();
                let st = r.stats.as_ref();
                let radio_name = cfg
                    .and_then(|c| c.name.as_deref())
                    .or_else(|| st.and_then(|s| s.name.as_deref()));
                let band = cfg
                    .and_then(|c| c.band.as_deref())
                    .or_else(|| st.and_then(|s| s.band.as_deref()));
                json!({
                    "device_mac": r.device.mac,
                    "device_name": r.device.name,
                    "model": r.device.model,
                    "uplink_type": r.device.uplink_type,
                    "uplink_channel": r.device.uplink_channel,
                    "uplink_ap_mac": r.device.uplink_ap_mac,
                    "radio_name": radio_name,
                    "band": band,
                    "cfg_channel": channel_setting_json(cfg.and_then(|c| c.channel.as_ref())),
                    "cfg_width_mhz": cfg.and_then(|c| c.width_mhz),
                    "tx_power_mode": cfg.and_then(|c| c.tx_power_mode.as_deref()),
                    "max_txpower_dbm": cfg.and_then(|c| c.max_txpower.map(|v| v.value())),
                    "antenna_gain_db": cfg.and_then(|c| c.antenna_gain.map(|v| v.value())),
                    "nss": cfg.and_then(|c| c.nss),
                    "min_rssi_enabled": cfg.and_then(|c| c.min_rssi_enabled),
                    "min_rssi_dbm": cfg.and_then(|c| c.min_rssi.map(|v| v.value())),
                    "op_channel": st.and_then(|s| s.channel),
                    "op_width_mhz": st.and_then(|s| s.width_mhz),
                    "tx_power_dbm": st.and_then(|s| s.tx_power.map(|v| v.value())),
                    "gain_db": st.and_then(|s| s.gain.map(|v| v.value())),
                    "cu_total_pct": st.and_then(|s| s.cu_total.map(|v| v.value())),
                    "cu_self_rx_pct": st.and_then(|s| s.cu_self_rx.map(|v| v.value())),
                    "cu_self_tx_pct": st.and_then(|s| s.cu_self_tx.map(|v| v.value())),
                    "airtime_not_self_pct": st.and_then(|s| s.airtime_not_self().map(|v| v.value())),
                    "tx_retries_pct": st.and_then(|s| s.tx_retries_pct.map(|v| v.value())),
                    "satisfaction_pct": st.and_then(|s| s.satisfaction.map(|v| v.value())),
                    "num_sta": st.and_then(|s| s.num_sta),
                    "state": st.and_then(|s| s.state.as_deref()),
                })
            })
            .collect();
        let mut fields = serde_json::Map::new();
        fields.insert("total_rows".to_string(), json!(total_rows));
        fields.insert("rows".to_string(), Value::Array(json_rows));
        return finish_json(
            target,
            latest,
            snapshot,
            site,
            InspectView::Radios,
            false,
            fields,
        );
    }

    if target.show_header() {
        print_header(latest, snapshot, site, InspectView::Radios);
    }
    if shown.is_empty() {
        println!("0 matching radio(s) (total matching: {total_rows})");
        return ExitCode::SUCCESS;
    }
    let table_rows: Vec<Vec<String>> = shown
        .iter()
        .map(|r| {
            let cfg = r.config.as_ref();
            let st = r.stats.as_ref();
            let rname = cfg
                .and_then(|c| c.name.as_deref())
                .or_else(|| st.and_then(|s| s.name.as_deref()));
            let band = cfg
                .and_then(|c| c.band.as_deref())
                .or_else(|| st.and_then(|s| s.band.as_deref()));
            let bw = st
                .and_then(|s| s.width_mhz)
                .or_else(|| cfg.and_then(|c| c.width_mhz));
            vec![
                san_opt(r.device.name.as_deref()),
                san(&r.device.mac),
                san_opt(rname),
                san_opt(band),
                fmt_channel_setting(cfg.and_then(|c| c.channel.as_ref())),
                fmt_opt_u16(st.and_then(|s| s.channel)),
                fmt_opt_u16(bw),
                fmt_opt_f64(st.and_then(|s| s.tx_power.map(|v| v.value())), 0),
                fmt_opt_f64(st.and_then(|s| s.cu_total.map(|v| v.value())), 0),
                fmt_opt_f64(st.and_then(|s| s.airtime_not_self().map(|v| v.value())), 0),
                fmt_opt_u64(st.and_then(|s| s.num_sta)),
            ]
        })
        .collect();
    print_table(
        "",
        &[
            "DEVICE", "MAC", "RADIO", "BAND", "CFG_CH", "OP_CH", "BW", "TX_DBM", "CU%", "OTHER%",
            "STA",
        ],
        &table_rows,
    );
    if shown.len() < total_rows {
        println!("showing {} of {} row(s)", shown.len(), total_rows);
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// View 2: neighbors
// ---------------------------------------------------------------------------

struct NeighborRow {
    bss: NeighborBss,
    observer_ap_name: Option<String>,
    overlaps_ap_radio: Option<bool>,
}

type ApRadioChannels = BTreeMap<(String, &'static str), Vec<(u32, u32, Option<i32>)>>;

fn compute_overlap(nb: &NeighborBss, ap_radios: &ApRadioChannels) -> Option<bool> {
    let band_key = nb.band.as_deref().and_then(canonical_band)?;
    let nb_ch = nb.channel?;
    let nb_bw = nb.width_mhz?;
    let nb_range =
        channel_freq_range_mhz_resolved(Some(band_key), nb_ch, nb_bw, nb.center_freq_mhz, None)?;
    let radios_on_band = ap_radios.get(&(nb.ap_mac.clone(), band_key))?;
    let mut any_valid = false;
    for &(ap_ch, ap_bw, ap_ext) in radios_on_band {
        if let Some(ap_range) =
            channel_freq_range_mhz_resolved(Some(band_key), ap_ch, ap_bw, None, ap_ext)
        {
            any_valid = true;
            if ranges_overlap(ap_range, nb_range) {
                return Some(true);
            }
        }
    }
    any_valid.then_some(false)
}

fn render_neighbors(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    device_filter: Option<&DeviceFilter>,
    band_filter: Option<&str>,
    limit: Option<usize>,
    target: RenderTarget<'_>,
) -> ExitCode {
    let Some(raw_neighbors) = neighbors(&snapshot.responses) else {
        if target.is_json() {
            let mut fields = serde_json::Map::new();
            fields.insert("total_rows".to_string(), json!(0));
            fields.insert("rows".to_string(), json!([]));
            return finish_json(
                target,
                latest,
                snapshot,
                site,
                InspectView::Neighbors,
                true,
                fields,
            );
        }
        if target.show_header() {
            print_header(latest, snapshot, site, InspectView::Neighbors);
        }
        println!("surface absent: stat_rogueap was not present in this snapshot");
        return ExitCode::SUCCESS;
    };

    let ap_names = device_display_names(&snapshot.responses);
    let mut ap_radios: ApRadioChannels = BTreeMap::new();
    if let Some(radio_list) = radios(&snapshot.responses) {
        for r in radio_list {
            let band_raw = r
                .stats
                .as_ref()
                .and_then(|s| s.band.as_deref())
                .or_else(|| r.config.as_ref().and_then(|c| c.band.as_deref()));
            let Some(band_key) = band_raw.and_then(canonical_band) else {
                continue;
            };
            let op_ch = r.stats.as_ref().and_then(|s| s.channel).map(u32::from);
            let op_bw = r
                .stats
                .as_ref()
                .and_then(|s| s.width_mhz)
                .or_else(|| r.config.as_ref().and_then(|c| c.width_mhz))
                .map(u32::from);
            let ext = r.stats.as_ref().and_then(|s| s.extchannel);
            if let (Some(ch), Some(bw)) = (op_ch, op_bw) {
                ap_radios
                    .entry((r.device.mac.clone(), band_key))
                    .or_default()
                    .push((ch, bw, ext));
            }
        }
    }

    let mut rows: Vec<NeighborRow> = raw_neighbors
        .into_iter()
        .filter_map(|bss| {
            let observer_ap_name = ap_names.get(&bss.ap_mac).cloned();
            if let Some(df) = device_filter
                && !df.matches(Some(bss.ap_mac.as_str()), observer_ap_name.as_deref())
            {
                return None;
            }
            if let Some(bf) = band_filter
                && !band_matches(bss.band.as_deref(), bf)
            {
                return None;
            }
            let overlaps_ap_radio = compute_overlap(&bss, &ap_radios);
            Some(NeighborRow {
                bss,
                observer_ap_name,
                overlaps_ap_radio,
            })
        })
        .collect();

    // Sort by strongest signal (dBm) descending, with absent signal last.
    rows.sort_by(|a, b| {
        let sig_ord = match (a.bss.signal, b.bss.signal) {
            (Some(sa), Some(sb)) => sb.value().total_cmp(&sa.value()),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        sig_ord
            .then_with(|| a.bss.ap_mac.cmp(&b.bss.ap_mac))
            .then_with(|| a.bss.bssid.cmp(&b.bss.bssid))
            .then_with(|| a.bss.channel.cmp(&b.bss.channel))
    });

    let total_rows = rows.len();
    let shown: &[NeighborRow] = match limit {
        Some(n) => &rows[..rows.len().min(n)],
        None => &rows,
    };

    if target.is_json() {
        let json_rows: Vec<Value> = shown
            .iter()
            .map(|r| {
                json!({
                    "observer_ap_mac": r.bss.ap_mac,
                    "observer_ap_name": r.observer_ap_name,
                    "bssid": r.bss.bssid,
                    "essid": r.bss.essid,
                    "band": r.bss.band,
                    "channel": r.bss.channel,
                    "width_mhz": r.bss.width_mhz,
                    "freq_mhz": r.bss.freq_mhz,
                    "center_freq_mhz": r.bss.center_freq_mhz,
                    "signal_dbm": r.bss.signal.map(|v| v.value()),
                    "noise_dbm": r.bss.noise.map(|v| v.value()),
                    "snr_db": r.bss.snr.map(|v| v.value()),
                    "last_seen_secs": r.bss.last_seen_secs,
                    "seen_ago_secs": uniscope::fields::neighbor_seen_ago_secs(
                        r.bss.last_seen_secs,
                        snapshot.collected_at_ms,
                    ),
                    "is_unifi": r.bss.is_unifi,
                    "overlaps_ap_radio": r.overlaps_ap_radio,
                })
            })
            .collect();
        let mut fields = serde_json::Map::new();
        fields.insert("total_rows".to_string(), json!(total_rows));
        fields.insert("rows".to_string(), Value::Array(json_rows));
        return finish_json(
            target,
            latest,
            snapshot,
            site,
            InspectView::Neighbors,
            false,
            fields,
        );
    }

    let ambiguous_names = ambiguous_device_names(&ap_names);
    if target.show_header() {
        print_header(latest, snapshot, site, InspectView::Neighbors);
    }
    if shown.is_empty() {
        println!("0 matching neighbor(s) (total matching: {total_rows})");
        return ExitCode::SUCCESS;
    }
    let table_rows: Vec<Vec<String>> = shown
        .iter()
        .map(|r| {
            let heard_by = format_device_label(
                Some(r.bss.ap_mac.as_str()),
                r.observer_ap_name.as_deref(),
                &ambiguous_names,
            );
            vec![
                heard_by,
                san_opt(r.bss.bssid.as_deref()),
                san_opt(r.bss.essid.as_deref()),
                san_opt(r.bss.band.as_deref()),
                fmt_opt_u32(r.bss.channel),
                fmt_opt_u32(r.bss.width_mhz),
                fmt_opt_f64(r.bss.signal.map(|v| v.value()), 0),
                fmt_opt_f64(r.bss.snr.map(|v| v.value()), 0),
                fmt_opt_bool(r.overlaps_ap_radio).to_string(),
            ]
        })
        .collect();
    print_table(
        "",
        &[
            "HEARD_BY", "BSSID", "ESSID", "BAND", "CH", "BW", "SIG_DBM", "SNR_DB", "OVERLAP",
        ],
        &table_rows,
    );
    if shown.len() < total_rows {
        println!("showing {} of {} row(s)", shown.len(), total_rows);
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// View 3: wlans (strictly secret-free via fields::wlans)
// ---------------------------------------------------------------------------

fn render_wlans(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    band_filter: Option<&str>,
    limit: Option<usize>,
    target: RenderTarget<'_>,
) -> ExitCode {
    let Some(mut rows) = wlans(&snapshot.responses) else {
        if target.is_json() {
            let mut fields = serde_json::Map::new();
            fields.insert("total_rows".to_string(), json!(0));
            fields.insert("rows".to_string(), json!([]));
            return finish_json(
                target,
                latest,
                snapshot,
                site,
                InspectView::Wlans,
                true,
                fields,
            );
        }
        if target.show_header() {
            print_header(latest, snapshot, site, InspectView::Wlans);
        }
        println!("surface absent: rest_wlanconf was not present in this snapshot");
        return ExitCode::SUCCESS;
    };

    if let Some(bf) = band_filter {
        rows.retain(|w| wlan_matches_band(w, bf));
    }

    rows.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    let total_rows = rows.len();
    let shown: &[WlanConfig] = match limit {
        Some(n) => &rows[..rows.len().min(n)],
        None => &rows,
    };

    if target.is_json() {
        let json_rows: Vec<Value> = shown
            .iter()
            .map(|w| {
                json!({
                    "id": w.id,
                    "name": w.name,
                    "enabled": w.enabled,
                    "is_guest": w.is_guest,
                    "wlan_band": w.wlan_band,
                    "wlan_bands": w.wlan_bands,
                    "dtim_mode": w.dtim_mode,
                    "dtim_ng": w.dtim_ng,
                    "dtim_na": w.dtim_na,
                    "dtim_6e": w.dtim_6e,
                    "minrate_ng_enabled": w.minrate_ng_enabled,
                    "minrate_ng_data_rate_kbps": w.minrate_ng_data_rate_kbps,
                    "minrate_na_enabled": w.minrate_na_enabled,
                    "minrate_na_data_rate_kbps": w.minrate_na_data_rate_kbps,
                    "bss_transition": w.bss_transition,
                    "rrm_enabled": w.rrm_enabled,
                    "fast_roaming_enabled": w.fast_roaming_enabled,
                    "pmf_mode": w.pmf_mode,
                    "wpa_mode": w.wpa_mode,
                    "wpa3_support": w.wpa3_support,
                    "wpa3_transition": w.wpa3_transition,
                    "roaming_assistant_ng_enabled": w.roaming_assistant_ng_enabled,
                    "roaming_assistant_ng_rssi_dbm": w.roaming_assistant_ng_rssi.map(|v| v.value()),
                    "roaming_assistant_na_enabled": w.roaming_assistant_na_enabled,
                    "roaming_assistant_na_rssi_dbm": w.roaming_assistant_na_rssi.map(|v| v.value()),
                    "roaming_assistant_6e_enabled": w.roaming_assistant_6e_enabled,
                    "roaming_assistant_6e_rssi_dbm": w.roaming_assistant_6e_rssi.map(|v| v.value()),
                    "mcastenhance_enabled": w.mcastenhance_enabled,
                    "bc_filter_enabled": w.bc_filter_enabled,
                    "proxy_arp": w.proxy_arp,
                    "uapsd_enabled": w.uapsd_enabled,
                    "mlo_enabled": w.mlo_enabled,
                })
            })
            .collect();
        let mut fields = serde_json::Map::new();
        fields.insert("total_rows".to_string(), json!(total_rows));
        fields.insert("rows".to_string(), Value::Array(json_rows));
        return finish_json(
            target,
            latest,
            snapshot,
            site,
            InspectView::Wlans,
            false,
            fields,
        );
    }

    if target.show_header() {
        print_header(latest, snapshot, site, InspectView::Wlans);
    }
    if shown.is_empty() {
        println!("0 matching WLAN(s) (total matching: {total_rows})");
        return ExitCode::SUCCESS;
    }
    let table_rows: Vec<Vec<String>> = shown
        .iter()
        .map(|w| {
            let bands = match w.wlan_bands.as_ref().filter(|b| !b.is_empty()) {
                Some(list) => san(&list.join(",")),
                None => san_opt(w.wlan_band.as_deref()),
            };
            let dtim = format!("{}/{}", fmt_opt_u64(w.dtim_ng), fmt_opt_u64(w.dtim_na));
            vec![
                san_opt(w.name.as_deref()),
                fmt_opt_bool(w.enabled).to_string(),
                bands,
                fmt_opt_bool(w.bss_transition).to_string(),
                fmt_opt_bool(w.rrm_enabled).to_string(),
                fmt_opt_bool(w.fast_roaming_enabled).to_string(),
                san_opt(w.pmf_mode.as_deref()),
                san_opt(w.wpa_mode.as_deref()),
                dtim,
                fmt_roam_asst(w),
            ]
        })
        .collect();
    print_table(
        "",
        &[
            "NAME",
            "ON",
            "BANDS",
            "BTM",
            "RRM",
            "FT",
            "PMF",
            "WPA",
            "DTIM(2/5)",
            "ROAM_ASST",
        ],
        &table_rows,
    );
    if shown.len() < total_rows {
        println!("showing {} of {} row(s)", shown.len(), total_rows);
    }
    ExitCode::SUCCESS
}

fn format_port_peer_cell(
    peers: Option<&Vec<PortPeer>>,
    ambiguous_device_names: &std::collections::BTreeSet<String>,
) -> String {
    let Some(list) = peers.filter(|v| !v.is_empty()) else {
        return "-".to_string();
    };
    let p = &list[0];
    let first = match p.kind {
        "device" => {
            let primary =
                format_device_label(p.mac.as_deref(), p.name.as_deref(), ambiguous_device_names);
            match p.model.as_deref() {
                Some(m) if !m.is_empty() => format!("{primary} ({})", san(m)),
                _ => primary,
            }
        }
        _ => {
            let primary = p
                .name
                .as_deref()
                .or(p.mac.as_deref())
                .map(san)
                .unwrap_or_else(|| "-".to_string());
            match p.oui.as_deref() {
                Some(o) if !o.is_empty() => format!("{primary} [{}]", san(o)),
                _ => primary,
            }
        }
    };
    if list.len() > 1 {
        format!("{first} (+{} more)", list.len() - 1)
    } else {
        first
    }
}

struct PortRow {
    device_mac: String,
    device_name: Option<String>,
    model: Option<String>,
    port: PortLink,
}

fn render_ports(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    device_filter: Option<&DeviceFilter>,
    limit: Option<usize>,
    target: RenderTarget<'_>,
) -> ExitCode {
    let Some(devs): Option<Vec<DeviceHealth>> = devices(&snapshot.responses) else {
        if target.is_json() {
            let mut fields = serde_json::Map::new();
            fields.insert("total_rows".to_string(), json!(0));
            fields.insert("rows".to_string(), json!([]));
            return finish_json(
                target,
                latest,
                snapshot,
                site,
                InspectView::Ports,
                true,
                fields,
            );
        }
        if target.show_header() {
            print_header(latest, snapshot, site, InspectView::Ports);
        }
        println!("surface absent: stat_device was not present in this snapshot");
        return ExitCode::SUCCESS;
    };

    // Devices that reported no `port_table` at all. They contribute no rows,
    // and are named so that "no rows" is not read as "no ports".
    let mut without_table: Vec<(String, Option<String>)> = Vec::new();
    let mut rows: Vec<PortRow> = Vec::new();
    for dev in devs {
        if let Some(df) = device_filter
            && !df.matches(Some(dev.mac.as_str()), dev.name.as_deref())
        {
            continue;
        }
        if dev.ports.is_none() {
            without_table.push((dev.mac.clone(), dev.name.clone()));
        }
        for port in dev.ports.into_iter().flatten() {
            rows.push(PortRow {
                device_mac: dev.mac.clone(),
                device_name: dev.name.clone(),
                model: dev.model.clone(),
                port,
            });
        }
    }

    rows.sort_by(|a, b| {
        a.device_name
            .cmp(&b.device_name)
            .then_with(|| a.device_mac.cmp(&b.device_mac))
            .then_with(|| a.port.port_idx.cmp(&b.port.port_idx))
    });

    let total_rows = rows.len();
    let shown: &[PortRow] = match limit {
        Some(n) => &rows[..rows.len().min(n)],
        None => &rows,
    };

    let peers_map = port_peers(&snapshot.responses);
    let peer_json = |p: &PortPeer| {
        json!({
            "kind": p.kind,
            "mac": p.mac,
            "name": p.name,
            "model": p.model,
            "oui": p.oui,
        })
    };

    if target.is_json() {
        let json_rows: Vec<Value> = shown
            .iter()
            .map(|r| {
                let peers: Vec<Value> = r
                    .port
                    .port_idx
                    .and_then(|idx| peers_map.get(&(r.device_mac.clone(), idx)))
                    .map(|list| list.iter().map(peer_json).collect())
                    .unwrap_or_default();
                json!({
                    "device_mac": r.device_mac,
                    "device_name": r.device_name,
                    "model": r.model,
                    "port_idx": r.port.port_idx,
                    "name": r.port.name,
                    "up": r.port.up,
                    "speed_mbps": r.port.speed_mbps,
                    "rx_errors": r.port.rx_errors,
                    "tx_errors": r.port.tx_errors,
                    "rx_dropped": r.port.rx_dropped,
                    "tx_dropped": r.port.tx_dropped,
                    "link_down_count": r.port.link_down_count,
                    "stp_state": r.port.stp_state,
                    "stp_state_changes": r.port.stp_state_changes,
                    "poe_enable": r.port.poe_enable,
                    "poe_good": r.port.poe_good,
                    "poe_power_watts": r.port.poe_power_watts,
                    "peers": peers,
                })
            })
            .collect();
        let mut fields = serde_json::Map::new();
        fields.insert("total_rows".to_string(), json!(total_rows));
        fields.insert("rows".to_string(), Value::Array(json_rows));
        fields.insert(
            "devices_without_port_table".to_string(),
            json!(
                without_table
                    .iter()
                    .map(|(mac, name)| json!({"mac": mac, "name": name}))
                    .collect::<Vec<_>>()
            ),
        );
        return finish_json(
            target,
            latest,
            snapshot,
            site,
            InspectView::Ports,
            false,
            fields,
        );
    }

    let ap_names = device_display_names(&snapshot.responses);
    let ambiguous_names = ambiguous_device_names(&ap_names);
    if target.show_header() {
        print_header(latest, snapshot, site, InspectView::Ports);
    }
    if !without_table.is_empty() {
        let labels: Vec<String> = without_table
            .iter()
            .map(|(mac, name)| {
                format_device_label(Some(mac.as_str()), name.as_deref(), &ambiguous_names)
            })
            .collect();
        println!(
            "{} device(s) reported no port_table (not reported, which is different from no ports): {}",
            labels.len(),
            labels.join(", ")
        );
    }
    if shown.is_empty() {
        println!("0 matching port(s) (total matching: {total_rows})");
        return ExitCode::SUCCESS;
    }
    let table_rows: Vec<Vec<String>> = shown
        .iter()
        .map(|r| {
            let dev_label = format_device_label(
                Some(r.device_mac.as_str()),
                r.device_name.as_deref(),
                &ambiguous_names,
            );
            let peer_cell = format_port_peer_cell(
                r.port
                    .port_idx
                    .and_then(|idx| peers_map.get(&(r.device_mac.clone(), idx))),
                &ambiguous_names,
            );
            vec![
                dev_label,
                fmt_opt_u64(r.port.port_idx),
                san_opt(r.port.name.as_deref()),
                fmt_opt_bool(r.port.up).to_string(),
                fmt_opt_u64(r.port.speed_mbps),
                fmt_opt_u64(r.port.rx_errors),
                fmt_opt_u64(r.port.tx_errors),
                san_opt(r.port.stp_state.as_deref()),
                fmt_opt_u64(r.port.stp_state_changes),
                fmt_opt_f64(r.port.poe_power_watts, 2),
                peer_cell,
            ]
        })
        .collect();
    print_table(
        "",
        &[
            "DEVICE",
            "IDX",
            "PORT_NAME",
            "UP",
            "MBPS",
            "RX_ERR",
            "TX_ERR",
            "STP",
            "STP_CHG",
            "POE_W",
            "PEER",
        ],
        &table_rows,
    );
    if shown.len() < total_rows {
        println!("showing {} of {} row(s)", shown.len(), total_rows);
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// View 5: clients
// ---------------------------------------------------------------------------

struct ClientRow {
    client: ClientRf,
    display_name: Option<String>,
    ap_name: Option<String>,
    sw_name: Option<String>,
}

fn render_clients(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    device_filter: Option<&DeviceFilter>,
    band_filter: Option<&str>,
    limit: Option<usize>,
    target: RenderTarget<'_>,
) -> ExitCode {
    let Some(raw_clients) = clients(&snapshot.responses) else {
        if target.is_json() {
            let mut fields = serde_json::Map::new();
            fields.insert("total_rows".to_string(), json!(0));
            fields.insert("rows".to_string(), json!([]));
            return finish_json(
                target,
                latest,
                snapshot,
                site,
                InspectView::Clients,
                true,
                fields,
            );
        }
        if target.show_header() {
            print_header(latest, snapshot, site, InspectView::Clients);
        }
        println!("surface absent: stat_sta was not present in this snapshot");
        return ExitCode::SUCCESS;
    };

    let ap_names = device_display_names(&snapshot.responses);
    let sta_names = client_display_names(&snapshot.responses);

    let mut rows: Vec<ClientRow> = raw_clients
        .into_iter()
        .filter_map(|client| {
            let ap_name = client
                .ap_mac
                .as_ref()
                .and_then(|mac| ap_names.get(mac).cloned());
            let sw_name = client
                .sw_mac
                .as_ref()
                .and_then(|mac| ap_names.get(mac).cloned());
            if let Some(df) = device_filter {
                // Use the exact same attachment choice here as in table rendering:
                // wired clients with `sw_mac` attach to their switch; otherwise
                // clients attach to `ap_mac`.
                let matched = if client.is_wired == Some(true) && client.sw_mac.is_some() {
                    df.matches(client.sw_mac.as_deref(), sw_name.as_deref())
                } else {
                    df.matches(client.ap_mac.as_deref(), ap_name.as_deref())
                };
                if !matched {
                    return None;
                }
            }
            if let Some(bf) = band_filter
                && !band_matches(client.band.as_deref(), bf)
            {
                return None;
            }
            let display_name = client
                .mac
                .as_ref()
                .and_then(|mac| sta_names.get(mac).cloned())
                .or_else(|| client.name.clone())
                .or_else(|| client.hostname.clone());
            Some(ClientRow {
                client,
                display_name,
                ap_name,
                sw_name,
            })
        })
        .collect();

    // Wireless clients first (weakest signal first), then wired, deterministic tie-break.
    rows.sort_by(|a, b| {
        let wired_ord = a
            .client
            .is_wired
            .unwrap_or(false)
            .cmp(&b.client.is_wired.unwrap_or(false));
        let sig_ord = match (a.client.signal, b.client.signal) {
            (Some(sa), Some(sb)) => sa.value().total_cmp(&sb.value()),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        wired_ord
            .then(sig_ord)
            .then_with(|| a.client.mac.cmp(&b.client.mac))
    });

    let total_rows = rows.len();
    let shown: &[ClientRow] = match limit {
        Some(n) => &rows[..rows.len().min(n)],
        None => &rows,
    };

    if target.is_json() {
        let json_rows: Vec<Value> = shown
            .iter()
            .map(|r| {
                let c = &r.client;
                json!({
                    "mac": c.mac,
                    "name": c.name,
                    "hostname": c.hostname,
                    "display_name": r.display_name,
                    "oui": c.oui,
                    "is_wired": c.is_wired,
                    "ap_mac": c.ap_mac,
                    "ap_name": r.ap_name,
                    "sw_mac": c.sw_mac,
                    "sw_name": r.sw_name,
                    "sw_port": c.sw_port,
                    "wired_rate_mbps": c.wired_rate_mbps,
                    "band": c.band,
                    "channel": c.channel,
                    "channel_width_mhz": c.channel_width_mhz,
                    "radio_proto": c.radio_proto,
                    "nss": c.nss,
                    "essid": c.essid,
                    "signal_dbm": c.signal.map(|v| v.value()),
                    "rssi_db": c.rssi.map(|v| v.value()),
                    "noise_dbm": c.noise.map(|v| v.value()),
                    "tx_rate_mbps": c.tx_rate.map(|v| v.value()),
                    "rx_rate_mbps": c.rx_rate.map(|v| v.value()),
                    "satisfaction_pct": c.satisfaction.map(|v| v.value()),
                    "tx_retries": c.tx_retries,
                    "wifi_tx_retries_pct": c.wifi_tx_retries_pct.map(|v| v.value()),
                    "wifi_tx_dropped": c.wifi_tx_dropped,
                    "tx_retry_burst_count": c.tx_retry_burst_count,
                    "powersave_enabled": c.powersave_enabled,
                    "fixed_ap_enabled": c.fixed_ap_enabled,
                    "fixed_ap_mac": c.fixed_ap_mac,
                    "roam_count": c.roam_count,
                    "assoc_time": c.assoc_time.map(|t| t.0),
                })
            })
            .collect();
        let mut fields = serde_json::Map::new();
        fields.insert("total_rows".to_string(), json!(total_rows));
        fields.insert("rows".to_string(), Value::Array(json_rows));
        return finish_json(
            target,
            latest,
            snapshot,
            site,
            InspectView::Clients,
            false,
            fields,
        );
    }

    let ambiguous_names = ambiguous_device_names(&ap_names);
    if target.show_header() {
        print_header(latest, snapshot, site, InspectView::Clients);
    }
    if shown.is_empty() {
        println!("0 matching client(s) (total matching: {total_rows})");
        return ExitCode::SUCCESS;
    }
    let table_rows: Vec<Vec<String>> = shown
        .iter()
        .map(|r| {
            let c = &r.client;
            let ap_or_sw_label = if c.is_wired == Some(true) && c.sw_mac.is_some() {
                let sw = format_device_label(
                    c.sw_mac.as_deref(),
                    r.sw_name.as_deref(),
                    &ambiguous_names,
                );
                match c.sw_port {
                    Some(p) => format!("{sw}#{p}"),
                    None => sw,
                }
            } else if c.ap_mac.is_some() {
                format_device_label(c.ap_mac.as_deref(), r.ap_name.as_deref(), &ambiguous_names)
            } else {
                "-".to_string()
            };
            vec![
                san_opt(r.display_name.as_deref()),
                san_opt(c.mac.as_deref()),
                ap_or_sw_label,
                san_opt(c.band.as_deref()),
                fmt_opt_u16(c.channel),
                fmt_opt_f64(c.signal.map(|v| v.value()), 0),
                fmt_opt_f64(c.rssi.map(|v| v.value()), 0),
                fmt_opt_f64(c.tx_rate.map(|v| v.value()), 1),
                fmt_opt_f64(c.rx_rate.map(|v| v.value()), 1),
                fmt_opt_f64(c.wifi_tx_retries_pct.map(|v| v.value()), 1),
                san_opt(c.oui.as_deref()),
            ]
        })
        .collect();
    print_table(
        "",
        &[
            "CLIENT", "MAC", "AP", "BAND", "CH", "SIG_DBM", "SNR_DB", "TX_MBPS", "RX_MBPS", "RET%",
            "OUI",
        ],
        &table_rows,
    );
    if shown.len() < total_rows {
        println!("showing {} of {} row(s)", shown.len(), total_rows);
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// View 6: wan (stat/health)
// ---------------------------------------------------------------------------

fn render_wan(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    limit: Option<usize>,
    target: RenderTarget<'_>,
) -> ExitCode {
    let Some(summary): Option<HealthSummary> = health(&snapshot.responses) else {
        if target.is_json() {
            let mut fields = serde_json::Map::new();
            fields.insert("total_rows".to_string(), json!(0));
            fields.insert("health".to_string(), Value::Null);
            return finish_json(
                target,
                latest,
                snapshot,
                site,
                InspectView::Wan,
                true,
                fields,
            );
        }
        if target.show_header() {
            print_header(latest, snapshot, site, InspectView::Wan);
        }
        println!("surface absent: stat_health was not present in this snapshot");
        return ExitCode::SUCCESS;
    };

    let total_monitors = summary.wan_monitors.len();
    let shown_monitors = match limit {
        Some(n) => &summary.wan_monitors[..total_monitors.min(n)],
        None => &summary.wan_monitors[..],
    };

    if target.is_json() {
        let monitors_json: Vec<Value> = shown_monitors
            .iter()
            .map(|m| {
                json!({
                    "target": m.target,
                    "monitor_type": m.monitor_type,
                    "availability_pct": m.availability_pct.map(|v| v.value()),
                    "latency_avg_ms": m.latency_avg_ms,
                })
            })
            .collect();
        let health_obj = json!({
            "wan": {
                "status": summary.wan_status,
                "num_disconnected": summary.wan_num_disconnected,
                "availability_pct": summary.wan_availability_pct.map(|v| v.value()),
                "latency_avg_ms": summary.wan_latency_avg_ms,
                "time_period_secs": summary.wan_time_period_secs,
                "total_monitors": total_monitors,
                "monitors": monitors_json,
            },
            "www": {
                "status": summary.www_status,
                "latency_ms": summary.www_latency_ms,
                "drops": summary.www_drops,
                "xput_down_mbps": summary.www_xput_down_mbps,
                "xput_up_mbps": summary.www_xput_up_mbps,
                "speedtest_ping_ms": summary.www_speedtest_ping_ms,
                "speedtest_status": summary.www_speedtest_status,
            },
            "wlan": {
                "status": summary.wlan_status,
                "num_adopted": summary.wlan_num_adopted,
                "num_disconnected": summary.wlan_num_disconnected,
                "num_pending": summary.wlan_num_pending,
            },
            "lan": {
                "status": summary.lan_status,
                "num_adopted": summary.lan_num_adopted,
                "num_disconnected": summary.lan_num_disconnected,
                "num_pending": summary.lan_num_pending,
            },
        });
        let mut fields = serde_json::Map::new();
        fields.insert("total_rows".to_string(), json!(total_monitors));
        fields.insert("health".to_string(), health_obj);
        return finish_json(
            target,
            latest,
            snapshot,
            site,
            InspectView::Wan,
            false,
            fields,
        );
    }

    if target.show_header() {
        print_header(latest, snapshot, site, InspectView::Wan);
    }
    println!(
        "wan:  status={}  disconnected={}  availability={}%  latency={}ms  period={}s",
        san_opt(summary.wan_status.as_deref()),
        fmt_opt_u64(summary.wan_num_disconnected),
        fmt_opt_f64(summary.wan_availability_pct.map(|v| v.value()), 2),
        fmt_opt_f64(summary.wan_latency_avg_ms, 1),
        fmt_opt_u64(summary.wan_time_period_secs),
    );
    println!(
        "www:  status={}  latency={}ms  drops={}  down={}Mbps  up={}Mbps  speedtest={}ms ({})",
        san_opt(summary.www_status.as_deref()),
        fmt_opt_f64(summary.www_latency_ms, 1),
        fmt_opt_u64(summary.www_drops),
        fmt_opt_f64(summary.www_xput_down_mbps, 1),
        fmt_opt_f64(summary.www_xput_up_mbps, 1),
        fmt_opt_f64(summary.www_speedtest_ping_ms, 1),
        san_opt(summary.www_speedtest_status.as_deref()),
    );
    println!(
        "wlan: status={}  adopted={}  disconnected={}  pending={}",
        san_opt(summary.wlan_status.as_deref()),
        fmt_opt_u64(summary.wlan_num_adopted),
        fmt_opt_u64(summary.wlan_num_disconnected),
        fmt_opt_u64(summary.wlan_num_pending),
    );
    println!(
        "lan:  status={}  adopted={}  disconnected={}  pending={}",
        san_opt(summary.lan_status.as_deref()),
        fmt_opt_u64(summary.lan_num_adopted),
        fmt_opt_u64(summary.lan_num_disconnected),
        fmt_opt_u64(summary.lan_num_pending),
    );
    if !shown_monitors.is_empty() {
        println!("\nWAN monitors:");
        let monitor_rows: Vec<Vec<String>> = shown_monitors
            .iter()
            .map(|m| {
                vec![
                    san_opt(m.target.as_deref()),
                    san_opt(m.monitor_type.as_deref()),
                    fmt_opt_f64(m.availability_pct.map(|v| v.value()), 2),
                    fmt_opt_f64(m.latency_avg_ms, 1),
                ]
            })
            .collect();
        print_table("  ", &["TARGET", "TYPE", "AVAIL%", "LAT_MS"], &monitor_rows);
        if shown_monitors.len() < total_monitors {
            println!(
                "  showing {} of {} monitor(s)",
                shown_monitors.len(),
                total_monitors
            );
        }
    }
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// View 7: all (single-decompression bundle of all six snapshot views)
// ---------------------------------------------------------------------------

fn render_all(
    latest: &SnapshotRef,
    snapshot: &Snapshot,
    site: &str,
    limit: Option<usize>,
    as_json: bool,
) -> ExitCode {
    if as_json {
        let mut radios_sec = serde_json::Map::new();
        let mut neighbors_sec = serde_json::Map::new();
        let mut wlans_sec = serde_json::Map::new();
        let mut ports_sec = serde_json::Map::new();
        let mut clients_sec = serde_json::Map::new();
        let mut wan_sec = serde_json::Map::new();

        render_radios(
            latest,
            snapshot,
            site,
            None,
            None,
            limit,
            RenderTarget::JsonCollect(&mut radios_sec),
        );
        render_neighbors(
            latest,
            snapshot,
            site,
            None,
            None,
            limit,
            RenderTarget::JsonCollect(&mut neighbors_sec),
        );
        render_wlans(
            latest,
            snapshot,
            site,
            None,
            limit,
            RenderTarget::JsonCollect(&mut wlans_sec),
        );
        render_ports(
            latest,
            snapshot,
            site,
            None,
            limit,
            RenderTarget::JsonCollect(&mut ports_sec),
        );
        render_clients(
            latest,
            snapshot,
            site,
            None,
            None,
            limit,
            RenderTarget::JsonCollect(&mut clients_sec),
        );
        render_wan(
            latest,
            snapshot,
            site,
            limit,
            RenderTarget::JsonCollect(&mut wan_sec),
        );

        let mut obj = serde_json::Map::new();
        obj.insert("schema".to_string(), json!(1));
        obj.insert("snapshot_stamp".to_string(), json!(latest.stamp));
        obj.insert("integrity_hash".to_string(), json!(latest.integrity_hash));
        obj.insert(
            "collected_at_ms".to_string(),
            json!(snapshot.collected_at_ms),
        );
        obj.insert("site".to_string(), json!(site));
        obj.insert("view".to_string(), json!(InspectView::All.as_str()));
        obj.insert("radios".to_string(), Value::Object(radios_sec));
        obj.insert("neighbors".to_string(), Value::Object(neighbors_sec));
        obj.insert("wlans".to_string(), Value::Object(wlans_sec));
        obj.insert("ports".to_string(), Value::Object(ports_sec));
        obj.insert("clients".to_string(), Value::Object(clients_sec));
        obj.insert("wan".to_string(), Value::Object(wan_sec));
        return emit_json(&Value::Object(obj));
    }

    print_header(latest, snapshot, site, InspectView::All);
    let body = || RenderTarget::Human { show_header: false };
    println!("\n=== radios ===");
    render_radios(latest, snapshot, site, None, None, limit, body());
    println!("\n=== neighbors ===");
    render_neighbors(latest, snapshot, site, None, None, limit, body());
    println!("\n=== wlans ===");
    render_wlans(latest, snapshot, site, None, limit, body());
    println!("\n=== ports ===");
    render_ports(latest, snapshot, site, None, limit, body());
    println!("\n=== clients ===");
    render_clients(latest, snapshot, site, None, None, limit, body());
    println!("\n=== wan ===");
    render_wan(latest, snapshot, site, limit, body());
    ExitCode::SUCCESS
}

// ---------------------------------------------------------------------------
// View 8: events (offline reader across archive/*.jsonl.zst + all.jsonl)
// ---------------------------------------------------------------------------

fn non_empty_str<'a>(obj: &'a serde_json::Map<String, Value>, key: &str) -> Option<&'a str> {
    obj.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn param_display(val: &Value) -> Option<String> {
    match val {
        Value::Object(map) => non_empty_str(map, "name")
            .or_else(|| non_empty_str(map, "hostname"))
            .or_else(|| non_empty_str(map, "id"))
            .map(str::to_string)
            .or_else(|| match map.get("value") {
                Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
                Some(Value::Number(n)) => Some(n.to_string()),
                Some(Value::Bool(b)) => Some(b.to_string()),
                _ => None,
            }),
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// Render a UniFi `message_raw` template by substituting `{TOKEN}` placeholders
/// from `parameters` without recursively re-scanning substituted text.
fn render_event_message(template: &str, params: Option<&serde_json::Map<String, Value>>) -> String {
    let Some(params) = params else {
        return template.to_string();
    };
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after_open = &rest[open + 1..];
        if let Some(close) = after_open.find('}') {
            let token = &after_open[..close];
            let valid_token = !token.is_empty()
                && token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_');
            if valid_token
                && let Some(val) = params.get(token)
                && let Some(rendered) = param_display(val)
            {
                out.push_str(&rendered);
                rest = &after_open[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after_open;
    }
    out.push_str(rest);
    out
}

fn param_entity(
    params: Option<&serde_json::Map<String, Value>>,
    key: &str,
) -> (Option<String>, Option<String>) {
    let Some(map) = params.and_then(|p| p.get(key)).and_then(Value::as_object) else {
        return (None, None);
    };
    let name = non_empty_str(map, "name")
        .or_else(|| non_empty_str(map, "hostname"))
        .map(str::to_string);
    let mac = non_empty_str(map, "id")
        .and_then(|id| Mac::parse(id).ok())
        .map(|m| m.as_str().to_string());
    (name, mac)
}

struct EventRow {
    id: String,
    ts_ms: u64,
    ts_utc: String,
    key: Option<String>,
    event: Option<String>,
    category: Option<String>,
    subcategory: Option<String>,
    severity: Option<String>,
    target: Option<String>,
    title: Option<String>,
    message: Option<String>,
    device: Option<String>,
    device_mac: Option<String>,
    device_from: Option<String>,
    device_to: Option<String>,
    client: Option<String>,
    client_mac: Option<String>,
    wlan: Option<String>,
}

fn project_event_row(ev: &InspectedEvent) -> EventRow {
    let obj = ev.record.as_object();
    let params = obj
        .and_then(|m| m.get("parameters"))
        .and_then(Value::as_object);
    let key = obj
        .and_then(|m| non_empty_str(m, "key"))
        .map(str::to_string);
    let event = obj
        .and_then(|m| non_empty_str(m, "event"))
        .map(str::to_string);
    let category = obj
        .and_then(|m| non_empty_str(m, "category"))
        .map(str::to_string);
    let subcategory = obj
        .and_then(|m| non_empty_str(m, "subcategory"))
        .map(str::to_string);
    let severity = obj
        .and_then(|m| non_empty_str(m, "severity"))
        .map(str::to_string);
    let target = obj
        .and_then(|m| non_empty_str(m, "target"))
        .map(str::to_string);
    let title = obj
        .and_then(|m| non_empty_str(m, "title_raw").or_else(|| non_empty_str(m, "title")))
        .map(str::to_string);
    let message = obj
        .and_then(|m| non_empty_str(m, "message_raw"))
        .map(|raw| render_event_message(raw, params))
        .or_else(|| {
            obj.and_then(|m| non_empty_str(m, "message"))
                .map(str::to_string)
        });

    let (dev_name, dev_mac) = {
        let (n, m) = param_entity(params, "DEVICE");
        if n.is_some() || m.is_some() {
            (n, m)
        } else {
            param_entity(params, "DEVICE_WITH_PORT")
        }
    };
    let (from_name, from_mac) = param_entity(params, "DEVICE_FROM");
    let (to_name, to_mac) = param_entity(params, "DEVICE_TO");
    let (client_name, client_mac) = param_entity(params, "CLIENT");
    let wlan = params.and_then(|p| p.get("WLAN")).and_then(param_display);

    EventRow {
        id: ev.id.clone(),
        ts_ms: ev.ts_ms,
        ts_utc: fmt_utc_ms(ev.ts_ms),
        key,
        event,
        category,
        subcategory,
        severity,
        target,
        title,
        message,
        device: dev_name,
        device_mac: dev_mac,
        device_from: from_name.or(from_mac),
        device_to: to_name.or(to_mac),
        client: client_name,
        client_mac,
        wlan,
    }
}

fn render_events(
    data_dir: &std::path::Path,
    site: &str,
    since_spec: Option<&str>,
    since_ms: Option<u64>,
    after_ms: Option<u64>,
    limit: Option<usize>,
    as_json: bool,
) -> ExitCode {
    let site_dir = data_dir.join("sites").join(site);
    let _lock = match SiteLock::acquire_shared_if_exists(&site_dir) {
        Ok(lock) => lock,
        Err(e) => {
            diag!("uniscope: acquiring shared site lock: {e}");
            return ExitCode::from(2);
        }
    };

    let events_dir = site_dir.join("events");
    let last_polled_ms = EventStore::read_cursor_stamp(data_dir, site);

    if !has_all_feed_on_disk(&events_dir) {
        if as_json {
            let payload = json!({
                "schema": 1,
                "site": site,
                "view": InspectView::Events.as_str(),
                "surface_absent": true,
                "since": since_spec,
                "after_ms": after_ms,
                "anchor_ms": Value::Null,
                "window_start_ms": Value::Null,
                "last_polled_ms": last_polled_ms,
                "archives_read": 0,
                "anomalies": 0,
                "gaps": [],
                "oldest_ts_ms": Value::Null,
                "newest_ts_ms": Value::Null,
                "total_rows": 0,
                "rows": [],
            });
            return emit_json(&payload);
        }
        println!(
            "events  ·  site {}  ·  last polled {}  ·  view: events",
            san(site),
            last_polled_ms.map_or_else(|| "absent".to_string(), fmt_utc_ms)
        );
        println!(
            "surface absent: no stored event log under events/ — run `collect --events` first"
        );
        return ExitCode::SUCCESS;
    }

    let (lower_bound, anchor_ms, window_start_ms) = if let Some(cut) = after_ms {
        (Some(EventLowerBound::Exclusive(cut)), None, None)
    } else if let Some(dur_ms) = since_ms {
        let summary = match summarize_all_feed(&events_dir) {
            Ok(s) => s,
            Err(e) => {
                diag!("uniscope: reading event log: {e}");
                return ExitCode::from(2);
            }
        };
        let newest_event_ms = summary.and_then(|s| s.newest_event_ms);
        let anchor = match (newest_event_ms, last_polled_ms) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        let start = anchor.map(|a| a.saturating_sub(dur_ms));
        (start.map(EventLowerBound::Inclusive), anchor, start)
    } else {
        (None, None, None)
    };

    let feed = match read_all_feed_since(&events_dir, lower_bound) {
        Ok(f) => f,
        Err(e) => {
            diag!("uniscope: reading event log: {e}");
            return ExitCode::from(2);
        }
    };

    let mut rows: Vec<EventRow> = feed.events.iter().map(project_event_row).collect();
    // Newest first so `--limit N` always returns the most recent events.
    rows.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms).then_with(|| b.id.cmp(&a.id)));

    let total_rows = rows.len();
    let shown: &[EventRow] = match limit {
        Some(n) => &rows[..rows.len().min(n)],
        None => &rows,
    };

    if as_json {
        let gaps_json: Vec<Value> = feed
            .gaps
            .iter()
            .map(|g| {
                json!({
                    "from_ms": g.from_ms,
                    "to_ms": g.to_ms,
                    "detected_at_ms": g.detected_at_ms,
                })
            })
            .collect();
        let rows_json: Vec<Value> = shown
            .iter()
            .map(|r| {
                json!({
                    "id": r.id,
                    "ts_ms": r.ts_ms,
                    "ts_utc": r.ts_utc,
                    "key": r.key,
                    "event": r.event,
                    "category": r.category,
                    "subcategory": r.subcategory,
                    "severity": r.severity,
                    "target": r.target,
                    "title": r.title,
                    "message": r.message,
                    "device": r.device,
                    "device_mac": r.device_mac,
                    "device_from": r.device_from,
                    "device_to": r.device_to,
                    "client": r.client,
                    "client_mac": r.client_mac,
                    "wlan": r.wlan,
                })
            })
            .collect();
        let payload = json!({
            "schema": 1,
            "site": site,
            "view": InspectView::Events.as_str(),
            "surface_absent": false,
            "since": since_spec,
            "after_ms": after_ms,
            "anchor_ms": anchor_ms,
            "window_start_ms": window_start_ms,
            "last_polled_ms": last_polled_ms,
            "archives_read": feed.archives_read,
            "anomalies": feed.anomalies,
            "gaps": gaps_json,
            "oldest_ts_ms": feed.oldest_ts_ms,
            "newest_ts_ms": feed.newest_ts_ms,
            "total_rows": total_rows,
            "rows": rows_json,
        });
        return emit_json(&payload);
    }

    let anom_clause = if feed.anomalies > 0 {
        format!(", {} anomaly(s)", feed.anomalies)
    } else {
        String::new()
    };
    println!(
        "events  ·  site {}  ·  last polled {}  ·  {} event(s), {} gap(s){}",
        san(site),
        last_polled_ms.map_or_else(|| "absent".to_string(), fmt_utc_ms),
        total_rows,
        feed.gaps.len(),
        anom_clause,
    );
    for gap in &feed.gaps {
        let to_desc = gap.to_ms.map_or_else(|| "open".to_string(), fmt_utc_ms);
        let det_desc = gap
            .detected_at_ms
            .map_or_else(|| "unknown".to_string(), fmt_utc_ms);
        println!(
            "  gap: {} .. {} (detected {})",
            fmt_utc_ms(gap.from_ms),
            to_desc,
            det_desc
        );
    }
    if shown.is_empty() {
        println!("0 matching event(s) (total matching: {total_rows})");
        return ExitCode::SUCCESS;
    }
    let table_rows: Vec<Vec<String>> = shown
        .iter()
        .map(|r| {
            let kind = r.key.as_deref().or(r.event.as_deref());
            vec![
                r.ts_utc.clone(),
                san_opt(r.severity.as_deref()),
                san_opt(kind),
                san_opt(r.message.as_deref().or(r.title.as_deref())),
            ]
        })
        .collect();
    print_table("", &["TIME_UTC", "SEV", "KEY", "MESSAGE"], &table_rows);
    if shown.len() < total_rows {
        println!("showing {} of {} event(s)", shown.len(), total_rows);
    }
    ExitCode::SUCCESS
}
