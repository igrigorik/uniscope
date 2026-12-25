//! Typed decode of the RF surface — the one module that knows UniFi's field
//! names, and the blast radius when Ubiquiti changes them.
//!
//! Decode discipline (I2): every measurement field is
//! `Option<T>`; `None` ⇐ key absent, JSON null, or present-with-undecodable
//! type (a bool where a number belongs). The wrong-type arm conflates
//! deliberately and in the safe direction — the result is `Indeterminate`
//! via I15, never a creatively-parsed number — with one exception where a
//! strange value is itself diagnostic: the config channel, which preserves
//! unrecognized spellings verbatim. There is no API to coalesce an absent
//! field into a default. Nothing here derives serde — extraction is
//! manual and explicit, so serde's field-default attribute on a measurement
//! is not merely banned but structurally impossible; that structural absence
//! is the PRIMARY defense. The token scan over `src/` and `tests/` in
//! `tests/fields_decode.rs` is the tripwire on top, and its scanner is dumb
//! enough that even naming the attribute here would trip it — hence this
//! wording. The typed model is
//! constructed ON READ from the verbatim raw responses and never persisted —
//! a decode bug is fixable retroactively across the whole log.
//!
//! Scope is demand-driven: a field is decoded when a rule or a view consumes
//! it, not before.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::types::{Db, Dbm, Mac, Mbps, Percent, UnixSeconds, Window};

/// Device identity for a radio. Join key is the MAC: device NAMES collide
/// (Measured — the redacted corpus contains two distinct APs both named
/// "device-1"), so anything keyed by name silently merges radios.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRef {
    pub mac: String,
    pub name: Option<String>,
    pub model: Option<String>,
    /// `uplink.type`: `"wire"` or `"wireless"` (Measured: 6 wire + 1
    /// wireless in the corpus — the mesh child). A wirelessly-meshed
    /// child's backhaul radio operates on its PARENT's channel regardless of
    /// its own pin, which is the benign explanation the channel-displacement
    /// rule must carry — and the reason `"auto"` is the only correct setting
    /// for that radio.
    pub uplink_type: Option<String>,
    /// `uplink.channel`: the parent's channel when the uplink is wireless
    /// (Measured: 44 on the corpus mesh child, absent on wired devices).
    /// Channel equality against the radio's operating channel is the
    /// expected-follow discriminator — no band table needed.
    pub uplink_channel: Option<u16>,
    /// Upstream wireless mesh parent AP MAC (`uplink_ap_mac` when present on
    /// `stat_device`; Measured on corpus wireless mesh child).
    pub uplink_ap_mac: Option<String>,
}

/// The configured channel — the single highest-signal fact in the API
/// a NUMBER when pinned, the STRING `"auto"` when the controller
/// owns it, with no console-UI equivalent. `Unrecognized` preserves any third
/// spelling verbatim rather than collapsing it into absence (rule 3: a
/// present-but-strange value is a different fact from a missing one).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelSetting {
    Pinned(u16),
    Auto,
    Unrecognized(String),
}

/// Intent: one `radio_table` entry (config plane).
#[derive(Debug, Clone, PartialEq)]
pub struct RadioConfig {
    /// Vendor radio name within the device, e.g. `wifi0` — the intra-device
    /// join key to stats, and the vendor's own FieldPath index (I18a).
    pub name: Option<String>,
    /// Band: `ng` (2.4 GHz) / `na` (5 GHz) as the vendor spells it.
    pub band: Option<String>,
    pub channel: Option<ChannelSetting>,
    /// `ht`: channel width in MHz (Measured: 20/40/80 as JSON ints).
    pub width_mhz: Option<u16>,
    pub tx_power_mode: Option<String>,
    /// `max_txpower`: hardware/regulatory maximum TX power in dBm.
    pub max_txpower: Option<Dbm>,
    /// `antenna_gain`: configured antenna gain in dBi.
    pub antenna_gain: Option<Db>,
    /// `nss`: number of spatial streams.
    pub nss: Option<u64>,
    /// Both carried deliberately: the fixture shows `min_rssi` VALUES
    /// persisting on radios where `min_rssi_enabled` is false — config
    /// residue from a past enablement. A rule that reads the value
    /// without the flag reports a kick threshold that is not in force.
    pub min_rssi_enabled: Option<bool>,
    pub min_rssi: Option<Dbm>,
}

/// `get/setting`'s `radio_ai` object — the optimizer's own configuration, and
/// the subject of this project's founding complaint.
///
/// BOTH booleans are carried and NEITHER is treated as the gate. The one
/// observed combination is `enabled: true` with `auto_enabled: false` and no
/// channel movement (Measured), which is consistent with `auto_enabled`
/// gating execution and does not isolate it. A rule that keys on one boolean
/// would be asserting a mechanism nobody has measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptimizerPolicy {
    pub enabled: Option<bool>,
    pub auto_enabled: Option<bool>,
    /// Cron expression in the CONTROLLER's timezone, which the payload does not
    /// state — so the schedule is reportable and not convertible.
    pub cron_expr: Option<String>,
    /// Which aspects it claims it will optimize, e.g. `["channel"]`.
    pub optimize: Option<Vec<String>>,
    /// Which bands it claims it will act on, e.g. `["ng","na","6e"]`.
    pub radios: Option<Vec<String>>,
}

// This struct deliberately does NOT decode `radios_configuration`,
// `ht_modes_*`, `channels_na`, `channels_blacklist`, or `exclude_devices`.
// They qualify each other — `channel_width` and `ht_modes_na` can disagree
// in the same object — so a rule that reads one without the rest reaches
// the wrong verdict. They get decoded together, with the rule that reads
// all of them.

/// Telemetry: one `radio_table_stats` entry (observation plane).
#[derive(Debug, Clone, PartialEq)]
pub struct RadioStats {
    pub name: Option<String>,
    pub band: Option<String>,
    /// OPERATING channel — comparing this against the configured
    /// `ChannelSetting` is the "configured channel not in effect" tell (I20).
    pub channel: Option<u16>,
    pub width_mhz: Option<u16>,
    pub cu_total: Option<Percent>,
    pub cu_self_rx: Option<Percent>,
    pub cu_self_tx: Option<Percent>,
    pub tx_retries_pct: Option<Percent>,
    pub satisfaction: Option<Percent>,
    pub num_sta: Option<u64>,
    pub state: Option<String>,
    pub tx_power: Option<Dbm>,
    /// `gain`: operating antenna gain in dBi.
    pub gain: Option<Db>,
    /// `extchannel`: HT40 extension channel direction (`+1`, `-1`, or `0`).
    pub extchannel: Option<i32>,
}

impl RadioStats {
    /// The window of every `cu_*` and trailing average in this struct:
    /// UNDOCUMENTED (I4). These figures are corroboration, never the sole
    /// basis for a verdict — extrapolating across an unknown window produced
    /// the confidently-wrong projection I4's origin records.
    pub fn cu_window(&self) -> Window {
        Window::Unknown
    }

    /// Airtime on this radio's channel that is NOT this radio's own traffic:
    /// `cu_total − cu_self_rx − cu_self_tx`. Named `airtime_not_self`, not
    /// "interference": the residual includes your own other APs on the same
    /// channel, and the CCA sensitivity bias under-counts non-WiFi energy.
    ///
    /// I6a: three independently-rounded integer percents can go negative;
    /// a negative residual yields `None` — never a clamp to zero, which is
    /// the same class of lie as defaulting, only more tempting because the
    /// output looks plausible. Any missing component also yields `None`.
    pub fn airtime_not_self(&self) -> Option<Percent> {
        let total = self.cu_total?.value();
        let rx = self.cu_self_rx?.value();
        let tx = self.cu_self_tx?.value();
        let residual = total - rx - tx;
        if residual < 0.0 {
            return None;
        }
        Some(Percent::new(residual))
    }
}

/// One radio: config (intent) AND stats (telemetry) in one struct — the
/// pairing is the point: separating them would bury the
/// pinned-vs-auto and configured-vs-operating comparisons. Joined per device
/// by radio `name`; an unpaired side stays `None` rather than being invented.
#[derive(Debug, Clone, PartialEq)]
pub struct Radio {
    pub device: DeviceRef,
    pub config: Option<RadioConfig>,
    pub stats: Option<RadioStats>,
}

/// Per-port physical link state from `stat/device`'s `port_table[]`.
///
/// Every measurement field is `Option<T>` (I2): absence stays absent, and
/// `speed_mbps` must always be read alongside `up` (a down port reports `speed: 10`
/// on the gateway and `speed: 0` on an access point — measured on the corpus).
#[derive(Debug, Clone, PartialEq)]
pub struct PortLink {
    pub port_idx: Option<u64>,
    pub name: Option<String>,
    pub up: Option<bool>,
    pub speed_mbps: Option<u64>,
    pub rx_errors: Option<u64>,
    pub tx_errors: Option<u64>,
    pub rx_dropped: Option<u64>,
    pub tx_dropped: Option<u64>,
    pub link_down_count: Option<u64>,
    pub stp_state: Option<String>,
    /// Sum of `change_count` across `stp_state_change_count[]`; `None` when
    /// the array is absent, empty, or carries no valid counts.
    pub stp_state_changes: Option<u64>,
    pub poe_enable: Option<bool>,
    pub poe_good: Option<bool>,
    pub poe_power_watts: Option<f64>,
}

/// One wired/wireless neighbor entry from `stat/device`'s `lldp_table[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LldpNeighbor {
    /// 1-based local port index (`local_port_idx` when `>= 1`; `-1` on
    /// wireless mesh `vwiresta` interfaces decodes to `None`).
    pub local_port_idx: Option<u64>,
    pub local_port_name: Option<String>,
    pub chassis_id: Option<String>,
    pub port_id: Option<String>,
    pub is_wired: Option<bool>,
}

/// Resolved peer attached to a `(device_mac, port_idx)` wired port, joined
/// across `stat_device` (`uplink` + `lldp_table`) and wired `stat_sta` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortPeer {
    /// `"device"` (adopted UniFi device or wired LLDP neighbor) or `"client"`
    /// (wired `stat_sta` station).
    pub kind: &'static str,
    pub mac: Option<String>,
    pub name: Option<String>,
    pub model: Option<String>,
    pub oui: Option<String>,
}

/// Device-level physical and liveness state from `stat/device`.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceHealth {
    pub mac: String,
    pub name: Option<String>,
    pub model: Option<String>,
    pub device_type: Option<String>,
    pub version: Option<String>,
    pub state: Option<u64>,
    pub uptime_secs: Option<u64>,
    pub uplink_type: Option<String>,
    pub uplink_up: Option<bool>,
    pub uplink_speed_mbps: Option<u64>,
    pub uplink_max_speed_mbps: Option<u64>,
    /// Upstream switch/AP MAC from `uplink.uplink_mac`.
    pub uplink_mac: Option<String>,
    /// Upstream switch/AP display name from `uplink.uplink_device_name`.
    pub uplink_device_name: Option<String>,
    /// 1-based port index on the upstream switch/AP (`uplink.uplink_remote_port` >= 1).
    pub uplink_remote_port: Option<u64>,
    /// 1-based local port index carrying the uplink (`uplink.port_idx` >= 1).
    pub uplink_port_idx: Option<u64>,
    /// Raw signed `uplink.port_idx` so rules can reject non-1-based sentinels
    /// (`<= 0`; `port_idx: -1` is present in `tests/fixtures/raw.json` on
    /// wireless uplinks, Measured) while keeping absent `port_idx` (`None`)
    /// distinct.
    pub uplink_port_idx_raw: Option<i64>,
    pub uplink_ap_mac: Option<String>,
    pub uplink_depth: Option<u64>,
    /// `uplink.rssi`: SNR in dB (positive, e.g. `28`), NOT dBm (I3).
    pub uplink_rssi_db: Option<Db>,
    pub total_used_power_watts: Option<f64>,
    pub total_max_power_watts: Option<f64>,
    pub has_temperature: Option<bool>,
    pub general_temperature_c: Option<f64>,
    /// `port_table` rows. `None` when the device row has no `port_table`;
    /// `Some(empty)` when it reported one with no rows. Both occur: the
    /// fixture corpus has access points with an empty table (Measured, 2 of 7
    /// rows), so "no port data" and "no ports" are kept apart.
    pub ports: Option<Vec<PortLink>>,
    /// `lldp_table` rows (`None` when absent).
    pub lldp: Option<Vec<LldpNeighbor>>,
}

/// Moving-window Wi-Fi TX latency telemetry (`vap_table[].wifi_tx_latency_mov`).
///
/// **Units are intentionally untyped (`Option<u64>`), never `ms`.**
/// Measured on the committed corpus (`tests/fixtures/raw.json`): this object
/// exhibits hardware-heterogeneous undeclared units across AP generations —
/// two access-point models report `avg=0..2`, `max=4000..50000`, whereas
/// a third model's `wifi0` reports `avg=927`, `min=315`, `max=5068`. Attaching a unit
/// (such as `ms` or `us`) would fabricate a claim the vendor payload does not
/// support (I2 / Rule 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VapTxLatency {
    pub avg: Option<u64>,
    pub min: Option<u64>,
    pub max: Option<u64>,
    pub total: Option<u64>,
    pub total_count: Option<u64>,
}

/// Per-VAP anomaly and latency telemetry from `stat/device`'s `vap_table[]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VapTelemetry {
    pub device: DeviceRef,
    pub bssid: Option<String>,
    pub essid: Option<String>,
    pub radio_name: Option<String>,
    pub band: Option<String>,
    pub num_sta: Option<u64>,
    /// `dns_avg_latency` in milliseconds when non-negative. Negative values
    /// (Measured: `-1` on two access points' `wifi0`) are a vendor sentinel
    /// for NOT MEASURED and decode to `None` (Rule 3).
    pub dns_avg_latency_ms: Option<u64>,
    /// `wifi_tx_latency_mov`: present on 7 of 8 corpus VAPs (absent on the
    /// mesh child's `wifi1`). Raw untyped counters; see [`VapTxLatency`].
    pub tx_latency: Option<VapTxLatency>,
    /// `None` when absent/null (I2); `Some({})` when present as an empty object.
    pub reasons_bar_chart: Option<BTreeMap<String, u64>>,
    /// `None` when absent/null (I2); `Some({})` when present as an empty object.
    pub anomalies_bar_chart: Option<BTreeMap<String, u64>>,
}

impl VapTelemetry {
    /// Detect the measured vendor placeholder sentinel on an empty VAP:
    /// `num_sta == Some(0)` with a present `anomalies_bar_chart` having at
    /// least 2 keys whose every value is `1` (Measured: the mesh child's `wifi1` carries
    /// all 16 keys set to `1` while `num_sta == 0`). Requiring `len >= 2`
    /// avoids misclassifying a single-key map with count 1 as a sentinel.
    pub fn anomalies_is_empty_vap_sentinel(&self) -> bool {
        self.num_sta == Some(0)
            && self
                .anomalies_bar_chart
                .as_ref()
                .is_some_and(|m| m.len() >= 2 && m.values().all(|&v| v == 1))
    }
}

/// Client RF observation from `stat/sta`.
#[derive(Debug, Clone, PartialEq)]
pub struct ClientRf {
    pub mac: Option<String>,
    /// Operator-assigned display name, when set.
    pub name: Option<String>,
    /// Wired clients legitimately lack every RF field (structured
    /// absence, derivable from this flag) — a rule evaluating a wired client
    /// for RF faults is wrong regardless of type system.
    pub is_wired: Option<bool>,
    /// Uplink signal as the AP hears the client, dBm. An uplink measurement
    /// standing in for a downlink decision — that asymmetry IS the
    /// sticky-client mechanism, not noise (AGENTS.md).
    pub signal: Option<Dbm>,
    /// Signal-above-noise, dB, positive (I3: typing this Dbm inverts
    /// every threshold).
    pub rssi: Option<Db>,
    pub noise: Option<Dbm>,
    pub tx_rate: Option<Mbps>,
    pub rx_rate: Option<Mbps>,
    pub radio_proto: Option<String>,
    pub band: Option<String>,
    pub ap_mac: Option<String>,
    pub channel: Option<u16>,
    pub channel_width_mhz: Option<u32>,
    pub nss: Option<u64>,
    pub essid: Option<String>,
    pub hostname: Option<String>,
    pub satisfaction: Option<Percent>,
    pub tx_retries: Option<u64>,
    pub wifi_tx_retries_pct: Option<Percent>,
    pub wifi_tx_dropped: Option<u64>,
    pub tx_retry_burst_count: Option<u64>,
    pub powersave_enabled: Option<bool>,
    pub fixed_ap_enabled: Option<bool>,
    pub fixed_ap_mac: Option<String>,
    pub roam_count: Option<u64>,
    pub assoc_time: Option<UnixSeconds>,
    /// Non-empty manufacturer OUI label reported by controller (`oui`).
    pub oui: Option<String>,
    /// Connected switch/AP MAC (`sw_mac`, or `last_uplink_mac` when `is_wired == Some(true)`).
    pub sw_mac: Option<String>,
    /// Connected 1-based switch/AP port (`sw_port`, or `last_uplink_remote_port` when `is_wired == Some(true)`).
    pub sw_port: Option<u64>,
    /// Negotiated wired link speed in Mbps (`wired_rate_mbps`).
    pub wired_rate_mbps: Option<u64>,
}

/// One neighboring BSS heard by an AP (`stat/rogueap`).
///
/// `ap_mac` is mandatory because a neighbor sighting without its hearing AP
/// vantage is not a measurement (Rule 5).
#[derive(Debug, Clone, PartialEq)]
pub struct NeighborBss {
    pub ap_mac: String,
    pub bssid: Option<String>,
    pub essid: Option<String>,
    pub band: Option<String>,
    pub channel: Option<u32>,
    pub width_mhz: Option<u32>,
    pub freq_mhz: Option<u32>,
    pub center_freq_mhz: Option<u32>,
    pub signal: Option<Dbm>,
    pub noise: Option<Dbm>,
    /// `rssi`: SNR in dB (positive), NOT dBm (I3).
    pub snr: Option<Db>,
    /// Controller epoch seconds when this neighboring BSS was last heard
    /// (`stat/rogueap.last_seen`, I11).
    ///
    /// Vendor `age` is deliberately NOT decoded as elapsed sighting age:
    /// Measured on both the committed fixture corpus (294/294 rows) and live
    /// UniFi Network 11.1.61 (2,139 rows), `age` stays frozen in `0..=29` s
    /// (age at `report_time`, inside the AP's ~30 s scan-inform cycle) while
    /// `last_seen` ages up to 24 hours, and is omitted altogether on older
    /// rows (~45% of live rows, all >= 44 min old).
    pub last_seen_secs: Option<u64>,
    pub is_unifi: Option<bool>,
}

/// Elapsed seconds since a `stat/rogueap` neighbor sighting was last heard,
/// measured from `last_seen_secs` (controller epoch seconds) against the
/// snapshot's `collected_at_ms` (collector epoch milliseconds).
///
/// Clock-domain honesty (I6a / I11 / Rule 3): returns `None` when either clock
/// is absent, when `last_seen_secs * 1000` overflows, or when `last_seen` leads
/// `collected_at_ms` by more than [`crate::attribute::CLOCK_SKEW_TOLERANCE_MS`]
/// (5 s) — never clamping a behind-clock collector to `0 s`.
pub fn neighbor_seen_ago_secs(
    last_seen_secs: Option<u64>,
    collected_at_ms: Option<u64>,
) -> Option<u64> {
    let last_seen_ms = last_seen_secs?.checked_mul(1_000)?;
    let collected_ms = collected_at_ms?;
    if last_seen_ms <= collected_ms {
        Some((collected_ms - last_seen_ms) / 1_000)
    } else if last_seen_ms - collected_ms <= crate::attribute::CLOCK_SKEW_TOLERANCE_MS {
        Some(0)
    } else {
        None
    }
}

/// Secret-free projection of one `rest/wlanconf` SSID configuration.
///
/// Never decodes or retains credential fields (`x_passphrase`, `x_iapp_key`,
/// `private_preshared_keys`, etc. — Rule 6a).
#[derive(Debug, Clone, PartialEq)]
pub struct WlanConfig {
    pub id: Option<String>,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub is_guest: Option<bool>,
    pub wlan_band: Option<String>,
    pub wlan_bands: Option<Vec<String>>,
    pub dtim_mode: Option<String>,
    pub dtim_ng: Option<u64>,
    pub dtim_na: Option<u64>,
    pub dtim_6e: Option<u64>,
    pub minrate_ng_enabled: Option<bool>,
    pub minrate_ng_data_rate_kbps: Option<u64>,
    pub minrate_na_enabled: Option<bool>,
    pub minrate_na_data_rate_kbps: Option<u64>,
    pub bss_transition: Option<bool>,
    pub rrm_enabled: Option<bool>,
    pub fast_roaming_enabled: Option<bool>,
    pub pmf_mode: Option<String>,
    pub wpa_mode: Option<String>,
    pub wpa3_support: Option<bool>,
    pub wpa3_transition: Option<bool>,
    pub roaming_assistant_ng_enabled: Option<bool>,
    pub roaming_assistant_ng_rssi: Option<Dbm>,
    pub roaming_assistant_na_enabled: Option<bool>,
    pub roaming_assistant_na_rssi: Option<Dbm>,
    pub roaming_assistant_6e_enabled: Option<bool>,
    pub roaming_assistant_6e_rssi: Option<Dbm>,
    pub mcastenhance_enabled: Option<bool>,
    pub bc_filter_enabled: Option<bool>,
    pub proxy_arp: Option<bool>,
    pub uapsd_enabled: Option<bool>,
    pub mlo_enabled: Option<bool>,
}

/// One WAN alerting monitor entry from `stat/health` (`uptime_stats.WAN.alerting_monitors[]`).
#[derive(Debug, Clone, PartialEq)]
pub struct WanMonitor {
    pub target: Option<String>,
    pub monitor_type: Option<String>,
    pub availability_pct: Option<Percent>,
    pub latency_avg_ms: Option<f64>,
}

/// Site subsystem health summary from `stat/health` (`wan`, `www`, `wlan`, `lan`).
#[derive(Debug, Clone, PartialEq)]
pub struct HealthSummary {
    pub wan_status: Option<String>,
    pub wan_num_disconnected: Option<u64>,
    pub wan_availability_pct: Option<Percent>,
    pub wan_latency_avg_ms: Option<f64>,
    pub wan_time_period_secs: Option<u64>,
    pub wan_monitors: Vec<WanMonitor>,
    pub www_status: Option<String>,
    pub www_latency_ms: Option<f64>,
    pub www_drops: Option<u64>,
    pub www_xput_down_mbps: Option<f64>,
    pub www_xput_up_mbps: Option<f64>,
    pub www_speedtest_ping_ms: Option<f64>,
    pub www_speedtest_status: Option<String>,
    pub wlan_status: Option<String>,
    pub wlan_num_adopted: Option<u64>,
    pub wlan_num_disconnected: Option<u64>,
    pub wlan_num_pending: Option<u64>,
    pub lan_status: Option<String>,
    pub lan_num_adopted: Option<u64>,
    pub lan_num_disconnected: Option<u64>,
    pub lan_num_pending: Option<u64>,
}

// ---------------------------------------------------------------------------
// Decode entry points. `None` at the top level ⇐ the ENDPOINT is absent from
// responses (couldn't check ≠ checked-and-empty, rules 3/3a); the reachability
// matrix says why. Rules map that None to Indeterminate (I15).
// ---------------------------------------------------------------------------

/// All radios across all devices, config joined to stats by (device MAC,
/// radio name).
pub fn radios(responses: &Map<String, Value>) -> Option<Vec<Radio>> {
    let rows = data_rows(responses.get("stat_device")?)?;
    let mut out = Vec::new();
    for device_row in rows {
        let Some(device) = device_ref(device_row) else {
            // A device row without a MAC cannot anchor identity; its radios
            // would be unjoinable and unattributable. Skipping silently would
            // hide it — but fabricating an identity is worse. The raw row
            // stays in the snapshot; rules see fewer radios than num-devices
            // implies and can say so.
            continue;
        };

        // A device row without a `radio_table` key (gateways and switches:
        // 3 of 7 rows in the fixture corpus, Measured) yields no radios, and
        // so would one with an empty table (not observed). The output of this
        // function is a list of radios, so neither case produces a value:
        // nothing here turns "no radio table" into a number. Callers that
        // count access points count devices that have at least one radio and
        // say so in their evidence.
        let configs: Vec<RadioConfig> = array_field(device_row, "radio_table")
            .map(|rows| rows.iter().map(radio_config).collect())
            .unwrap_or_default();
        let stats: Vec<RadioStats> = array_field(device_row, "radio_table_stats")
            .map(|rows| rows.iter().map(radio_stats).collect())
            .unwrap_or_default();

        // Join by radio name within this device. Unpaired sides survive as
        // half-radios: a config with no telemetry (radio down?) and telemetry
        // with no config (schema drift?) are both facts worth surfacing.
        let mut used_stats = vec![false; stats.len()];
        for config in configs {
            let paired = stats
                .iter()
                .enumerate()
                .find(|(i, s)| !used_stats[*i] && s.name.is_some() && s.name == config.name);
            let stats_side = paired.map(|(i, s)| {
                used_stats[i] = true;
                s.clone()
            });
            out.push(Radio {
                device: device.clone(),
                config: Some(config),
                stats: stats_side,
            });
        }
        for (i, s) in stats.iter().enumerate() {
            if !used_stats[i] {
                out.push(Radio {
                    device: device.clone(),
                    config: None,
                    stats: Some(s.clone()),
                });
            }
        }
    }
    Some(out)
}

/// All clients from `stat/sta`.
/// Decode `radio_ai` out of the `get/setting` projection.
///
/// `None` means the surface or the row is absent — which is NOT "the optimizer
/// is off". The I21 projection may have dropped it, the endpoint may have
/// failed, or this controller may not ship it; all three are "we cannot say",
/// and rules must declare `Indeterminate` rather than read absence as safety.
pub fn optimizer(responses: &Map<String, Value>) -> Option<OptimizerPolicy> {
    let rows = data_rows(responses.get("get_setting")?)?;
    let row = rows
        .iter()
        .find(|r| str_field(r, "key").as_deref() == Some("radio_ai"))?;
    let strings = |key: &str| -> Option<Vec<String>> {
        Some(
            row.get(key)?
                .as_array()?
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect(),
        )
    };
    Some(OptimizerPolicy {
        enabled: row.get("enabled").and_then(Value::as_bool),
        auto_enabled: row.get("auto_enabled").and_then(Value::as_bool),
        cron_expr: str_field(row, "cron_expr"),
        optimize: strings("optimize"),
        radios: strings("radios"),
    })
}

/// All devices from `stat/device` with uplink, uptime, and `port_table` state.
///
/// `None` when `stat_device` is absent or non-array (rules 3/3a); rows without
/// a `mac` are skipped rather than given a fabricated identity.
pub fn devices(responses: &Map<String, Value>) -> Option<Vec<DeviceHealth>> {
    let rows = data_rows(responses.get("stat_device")?)?;
    let mut out = Vec::new();
    for row in rows {
        let Some(mac) = mac_field(row, "mac") else {
            continue;
        };
        let uplink = row.get("uplink");
        let ports =
            array_field(row, "port_table").map(|entries| entries.iter().map(port_link).collect());
        let lldp = array_field(row, "lldp_table")
            .map(|entries| entries.iter().map(lldp_neighbor).collect());
        out.push(DeviceHealth {
            mac,
            name: str_field(row, "name"),
            model: str_field(row, "model"),
            device_type: str_field(row, "type"),
            version: str_field(row, "version"),
            state: u64_field(row, "state"),
            uptime_secs: u64_field(row, "uptime"),
            uplink_type: uplink
                .and_then(|u| u.get("type"))
                .and_then(Value::as_str)
                .map(String::from),
            uplink_up: uplink.and_then(|u| u.get("up")).and_then(Value::as_bool),
            uplink_speed_mbps: uplink.and_then(|u| u.get("speed")).and_then(Value::as_u64),
            uplink_max_speed_mbps: uplink
                .and_then(|u| u.get("max_speed"))
                .and_then(Value::as_u64),
            uplink_mac: uplink
                .and_then(|u| mac_field(u, "uplink_mac"))
                .filter(|s| !s.is_empty()),
            uplink_device_name: uplink
                .and_then(|u| str_field(u, "uplink_device_name"))
                .filter(|s| !s.trim().is_empty()),
            uplink_remote_port: uplink
                .and_then(|u| u64_field(u, "uplink_remote_port"))
                .filter(|&p| p >= 1),
            uplink_port_idx: uplink
                .and_then(|u| u64_field(u, "port_idx"))
                .filter(|&p| p >= 1),
            uplink_port_idx_raw: uplink
                .and_then(|u| u.get("port_idx"))
                .and_then(Value::as_i64),
            uplink_ap_mac: mac_field(row, "uplink_ap_mac"),
            uplink_depth: u64_field(row, "uplink_depth"),
            uplink_rssi_db: uplink
                .and_then(|u| u.get("rssi"))
                .and_then(Value::as_f64)
                .map(Db::new),
            total_used_power_watts: f64_or_str_field(row, "total_used_power"),
            total_max_power_watts: f64_or_str_field(row, "total_max_power"),
            has_temperature: bool_field(row, "has_temperature"),
            general_temperature_c: f64_field(row, "general_temperature"),
            ports,
            lldp,
        });
    }
    Some(out)
}

/// Join `(device_mac, port_idx)` across `stat_device` (`uplink` + wired
/// `lldp_table`) and wired `stat_sta` clients so `inspect ports` and port
/// health rules surface what hardware is plugged into each port.
///
/// Infrastructure peers (`kind == "device"`) are ordered ahead of client
/// stations (`kind == "client"`) so a downstream switch port always leads with
/// the switch itself rather than an arbitrary client behind it.
pub fn port_peers(responses: &Map<String, Value>) -> BTreeMap<(String, u64), Vec<PortPeer>> {
    let mut map: BTreeMap<(String, u64), Vec<PortPeer>> = BTreeMap::new();
    let push_unique =
        |map: &mut BTreeMap<(String, u64), Vec<PortPeer>>, key: (String, u64), peer: PortPeer| {
            let slot = map.entry(key).or_default();
            let dup = slot
                .iter()
                .any(|p| p.kind == peer.kind && p.mac.is_some() && p.mac == peer.mac)
                || slot.contains(&peer);
            if !dup {
                slot.push(peer);
            }
        };

    if let Some(devs) = devices(responses) {
        let dev_meta: BTreeMap<String, (Option<String>, Option<String>)> = devs
            .iter()
            .map(|d| (d.mac.clone(), (d.name.clone(), d.model.clone())))
            .collect();

        for d in &devs {
            // 1. Wired `uplink` links `d` (child) <-> `uplink_mac` (parent) on both ends.
            if d.uplink_type.as_deref() == Some("wire")
                && let Some(ref parent_mac) = d.uplink_mac
            {
                let (p_name, p_model) = dev_meta
                    .get(parent_mac)
                    .cloned()
                    .unwrap_or_else(|| (d.uplink_device_name.clone(), None));
                if let Some(local_idx) = d.uplink_port_idx {
                    push_unique(
                        &mut map,
                        (d.mac.clone(), local_idx),
                        PortPeer {
                            kind: "device",
                            mac: Some(parent_mac.clone()),
                            name: p_name,
                            model: p_model,
                            oui: None,
                        },
                    );
                }
                if let Some(remote_idx) = d.uplink_remote_port {
                    push_unique(
                        &mut map,
                        (parent_mac.clone(), remote_idx),
                        PortPeer {
                            kind: "device",
                            mac: Some(d.mac.clone()),
                            name: d.name.clone(),
                            model: d.model.clone(),
                            oui: None,
                        },
                    );
                }
            }

            // 2. Wired `lldp_table` entries (`is_wired == Some(true)`, never assuming
            //    absent `is_wired` is wired per Rule 3) attach discovered LLDP
            //    neighbors to `local_port_idx`.
            for entry in d.lldp.iter().flatten() {
                if entry.is_wired != Some(true) {
                    continue;
                }
                let (Some(local_idx), Some(chassis)) =
                    (entry.local_port_idx, entry.chassis_id.as_ref())
                else {
                    continue;
                };
                let (p_name, p_model) = dev_meta.get(chassis).cloned().unwrap_or((None, None));
                push_unique(
                    &mut map,
                    (d.mac.clone(), local_idx),
                    PortPeer {
                        kind: "device",
                        mac: Some(chassis.clone()),
                        name: p_name,
                        model: p_model,
                        oui: None,
                    },
                );
            }
        }
    }

    // 3. Wired `stat_sta` clients attach to their leaf `(sw_mac, sw_port)`.
    if let Some(stas) = clients(responses) {
        let sta_names = client_display_names(responses);
        for c in stas {
            if c.is_wired != Some(true) {
                continue;
            }
            let (Some(sw_mac), Some(sw_port)) = (c.sw_mac.clone(), c.sw_port) else {
                continue;
            };
            let display_name = c
                .mac
                .as_ref()
                .and_then(|m| sta_names.get(m).cloned())
                .or_else(|| c.name.clone())
                .or_else(|| c.hostname.clone());
            push_unique(
                &mut map,
                (sw_mac, sw_port),
                PortPeer {
                    kind: "client",
                    mac: c.mac,
                    name: display_name,
                    model: None,
                    oui: c.oui,
                },
            );
        }
    }

    map
}

/// Concise raw description of one [`PortPeer`] (caller sanitizes for terminal
/// when rendering human output).
pub fn describe_port_peer(peer: &PortPeer) -> String {
    let primary = peer
        .name
        .as_deref()
        .or(peer.mac.as_deref())
        .unwrap_or("unknown");
    match peer.kind {
        "device" => match (peer.model.as_deref(), peer.mac.as_deref()) {
            (Some(model), Some(mac)) if peer.name.is_some() => {
                format!("{primary} ({model}, {mac})")
            }
            (Some(model), _) => format!("{primary} ({model})"),
            (None, Some(mac)) if peer.name.is_some() => format!("{primary} ({mac})"),
            _ => primary.to_string(),
        },
        _ => match (peer.oui.as_deref(), peer.mac.as_deref()) {
            (Some(oui), Some(mac)) if peer.name.is_some() => format!("{primary} [{oui}, {mac}]"),
            (Some(oui), _) => format!("{primary} [{oui}]"),
            (None, Some(mac)) if peer.name.is_some() => format!("{primary} ({mac})"),
            _ => primary.to_string(),
        },
    }
}

/// All VAP telemetry rows across all devices from `stat/device`'s `vap_table[]`.
///
/// `None` when `stat_device` is absent or non-array (rules 3/3a); device rows
/// without a `mac` are skipped rather than given a fabricated identity.
pub fn vaps(responses: &Map<String, Value>) -> Option<Vec<VapTelemetry>> {
    let rows = data_rows(responses.get("stat_device")?)?;
    let mut out = Vec::new();
    for device_row in rows {
        let Some(device) = device_ref(device_row) else {
            continue;
        };
        let Some(vap_rows) = array_field(device_row, "vap_table") else {
            continue;
        };
        for vap_row in vap_rows {
            out.push(vap_telemetry(device.clone(), vap_row));
        }
    }
    Some(out)
}

pub fn clients(responses: &Map<String, Value>) -> Option<Vec<ClientRf>> {
    let rows = data_rows(responses.get("stat_sta")?)?;
    Some(rows.iter().map(client_rf).collect())
}

/// All neighboring BSS sightings from `stat/rogueap`.
///
/// `None` when `stat_rogueap` is absent or non-array (rules 3/3a); rows
/// without a hearing `ap_mac` vantage are skipped rather than fabricated.
pub fn neighbors(responses: &Map<String, Value>) -> Option<Vec<NeighborBss>> {
    let rows = data_rows(responses.get("stat_rogueap")?)?;
    let mut out = Vec::new();
    for row in rows {
        let Some(ap_mac) = mac_field(row, "ap_mac") else {
            continue;
        };
        out.push(NeighborBss {
            ap_mac,
            bssid: mac_field(row, "bssid"),
            essid: str_field(row, "essid"),
            band: str_field(row, "radio").or_else(|| str_field(row, "band")),
            channel: u32_field(row, "channel"),
            width_mhz: u32_field(row, "bw"),
            freq_mhz: u32_field(row, "freq"),
            center_freq_mhz: u32_field(row, "center_freq"),
            signal: f64_field(row, "signal").map(Dbm::new),
            noise: f64_field(row, "noise").map(Dbm::new),
            snr: f64_field(row, "rssi").map(Db::new),
            last_seen_secs: u64_field(row, "last_seen"),
            is_unifi: bool_field(row, "is_unifi"),
        });
    }
    Some(out)
}

/// Secret-free projection of `rest/wlanconf`.
///
/// `None` when `rest_wlanconf` is absent or non-array (rules 3/3a). Never
/// reads credential fields (`x_passphrase`, `x_iapp_key`,
/// `private_preshared_keys`, etc. — Rule 6a).
pub fn wlans(responses: &Map<String, Value>) -> Option<Vec<WlanConfig>> {
    let rows = data_rows(responses.get("rest_wlanconf")?)?;
    Some(rows.iter().map(wlan_config).collect())
}

/// Site subsystem health summary from `stat/health`.
///
/// `None` when `stat_health` is absent, non-array, empty `[]`, or contains no
/// populated subsystem fields (rules 3/3a). Reads top-level fields first with
/// fallback to `extra` so both raw UniFi 11.x responses and the committed
/// `health.json` fixture shape decode cleanly.
pub fn health(responses: &Map<String, Value>) -> Option<HealthSummary> {
    let rows = data_rows(responses.get("stat_health")?)?;
    if rows.is_empty() {
        return None;
    }
    let mut summary = HealthSummary {
        wan_status: None,
        wan_num_disconnected: None,
        wan_availability_pct: None,
        wan_latency_avg_ms: None,
        wan_time_period_secs: None,
        wan_monitors: Vec::new(),
        www_status: None,
        www_latency_ms: None,
        www_drops: None,
        www_xput_down_mbps: None,
        www_xput_up_mbps: None,
        www_speedtest_ping_ms: None,
        www_speedtest_status: None,
        wlan_status: None,
        wlan_num_adopted: None,
        wlan_num_disconnected: None,
        wlan_num_pending: None,
        lan_status: None,
        lan_num_adopted: None,
        lan_num_disconnected: None,
        lan_num_pending: None,
    };

    for row in rows {
        let Some(sub) = health_str(row, "subsystem") else {
            continue;
        };
        match sub.as_str() {
            "wan" => {
                summary.wan_status = health_str(row, "status");
                summary.wan_num_disconnected = health_u64(row, "num_disconnected");
                if let Some(wan_stats) = health_field(row, "uptime_stats")
                    .and_then(|u| u.get("WAN"))
                    .filter(|v| v.is_object())
                {
                    summary.wan_availability_pct =
                        f64_field(wan_stats, "availability").map(Percent::new);
                    summary.wan_latency_avg_ms = f64_field(wan_stats, "latency_average");
                    summary.wan_time_period_secs = u64_field(wan_stats, "time_period");
                    if let Some(monitors) = array_field(wan_stats, "alerting_monitors") {
                        summary.wan_monitors = monitors
                            .iter()
                            .map(|m| WanMonitor {
                                target: str_field(m, "target"),
                                monitor_type: str_field(m, "type"),
                                availability_pct: f64_field(m, "availability").map(Percent::new),
                                latency_avg_ms: f64_field(m, "latency_average"),
                            })
                            .collect();
                    }
                }
            }
            "www" => {
                summary.www_status = health_str(row, "status");
                summary.www_latency_ms = health_f64(row, "latency");
                summary.www_drops = health_u64(row, "drops");
                summary.www_xput_down_mbps = health_f64(row, "xput_down");
                summary.www_xput_up_mbps = health_f64(row, "xput_up");
                summary.www_speedtest_ping_ms = health_f64(row, "speedtest_ping");
                summary.www_speedtest_status = health_str(row, "speedtest_status");
            }
            "wlan" => {
                summary.wlan_status = health_str(row, "status");
                summary.wlan_num_adopted = health_u64(row, "num_adopted");
                summary.wlan_num_disconnected = health_u64(row, "num_disconnected");
                summary.wlan_num_pending = health_u64(row, "num_pending");
            }
            "lan" => {
                summary.lan_status = health_str(row, "status");
                summary.lan_num_adopted = health_u64(row, "num_adopted");
                summary.lan_num_disconnected = health_u64(row, "num_disconnected");
                summary.lan_num_pending = health_u64(row, "num_pending");
            }
            _ => {}
        }
    }
    let any_populated = summary.wan_status.is_some()
        || summary.wan_num_disconnected.is_some()
        || summary.wan_availability_pct.is_some()
        || summary.wan_latency_avg_ms.is_some()
        || summary.wan_time_period_secs.is_some()
        || !summary.wan_monitors.is_empty()
        || summary.www_status.is_some()
        || summary.www_latency_ms.is_some()
        || summary.www_drops.is_some()
        || summary.www_xput_down_mbps.is_some()
        || summary.www_xput_up_mbps.is_some()
        || summary.www_speedtest_ping_ms.is_some()
        || summary.www_speedtest_status.is_some()
        || summary.wlan_status.is_some()
        || summary.wlan_num_adopted.is_some()
        || summary.wlan_num_disconnected.is_some()
        || summary.wlan_num_pending.is_some()
        || summary.lan_status.is_some()
        || summary.lan_num_adopted.is_some()
        || summary.lan_num_disconnected.is_some()
        || summary.lan_num_pending.is_some();
    any_populated.then_some(summary)
}

/// The controller's band codes, and the spellings people type for them, as
/// one of `"ng"` (2.4 GHz), `"na"` (5 GHz) or `"6e"` (6 GHz). `None` for
/// anything else: a band is named or it is unknown, never guessed from a
/// channel number.
pub fn canonical_band(band: &str) -> Option<&'static str> {
    match band.to_ascii_lowercase().as_str() {
        "ng" | "2g" | "2.4g" => Some("ng"),
        "na" | "5g" => Some("na"),
        "6e" | "6g" => Some("6e"),
        _ => None,
    }
}

/// The band a frequency lies in, as [`canonical_band`] spells it. `None`
/// outside the three Wi-Fi bands this tool has a channel plan for.
pub fn band_of_frequency_mhz(mhz: u32) -> Option<&'static str> {
    match mhz {
        2400..=2499 => Some("ng"),
        5150..=5899 => Some("na"),
        5925..=7124 => Some("6e"),
        _ => None,
    }
}

/// Every legal way a BSS whose primary 20 MHz channel is `channel` can occupy
/// `bw_mhz`, as `(low_mhz, high_mhz)` ranges. Each range contains the primary
/// channel and lies inside the band. Empty when the channel or the width does
/// not exist in that band.
///
/// Channel plans are Sourced from IEEE 802.11 (Annex E operating classes), not
/// measured: the fixture corpus exercises 2.4 GHz at 20/40 MHz and 5 GHz at
/// 20/40/80 MHz only. Regulatory domains that forbid some of these channels
/// are not modelled; a channel a radio reports is taken to be one it may use.
fn channelizations(band: &str, channel: u32, bw_mhz: u32) -> Vec<(u32, u32)> {
    match band {
        "ng" => {
            let center = match channel {
                1..=13 => 2407 + 5 * channel,
                // Channel 14 sits off the 5 MHz raster and is 20 MHz only.
                14 => 2484,
                _ => return Vec::new(),
            };
            match bw_mhz {
                20 => vec![(center - 10, center + 10)],
                40 if channel <= 13 => {
                    // The secondary channel is four channels above or below
                    // the primary and must itself be one of 1..=13.
                    let mut out = Vec::new();
                    if channel <= 9 {
                        out.push((center - 10, center + 30));
                    }
                    if channel >= 5 {
                        out.push((center - 30, center + 10));
                    }
                    out
                }
                _ => Vec::new(),
            }
        }
        "na" => {
            const VALID_20: &[u32] = &[
                36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
                140, 144, 149, 153, 157, 161, 165, 169, 173, 177,
            ];
            const BLOCKS_40: &[(u32, u32)] = &[
                (36, 40),
                (44, 48),
                (52, 56),
                (60, 64),
                (100, 104),
                (108, 112),
                (116, 120),
                (124, 128),
                (132, 136),
                (140, 144),
                (149, 153),
                (157, 161),
                (165, 169),
                (173, 177),
            ];
            const BLOCKS_80: &[(u32, u32)] = &[
                (36, 48),
                (52, 64),
                (100, 112),
                (116, 128),
                (132, 144),
                (149, 161),
                (165, 177),
            ];
            const BLOCKS_160: &[(u32, u32)] = &[(36, 64), (100, 128), (149, 177)];

            if !VALID_20.contains(&channel) {
                return Vec::new();
            }
            let blocks: &[(u32, u32)] = match bw_mhz {
                20 => &[(channel, channel)],
                40 => BLOCKS_40,
                80 => BLOCKS_80,
                160 => BLOCKS_160,
                _ => &[],
            };
            blocks
                .iter()
                .filter(|(lo, hi)| (*lo..=*hi).contains(&channel))
                .map(|(lo, hi)| (5000 + 5 * lo - 10, 5000 + 5 * hi + 10))
                .collect()
        }
        "6e" => {
            // Channel 2 (5935 MHz) is a 20 MHz channel below the main raster.
            if channel == 2 {
                return if bw_mhz == 20 {
                    vec![(5925, 5945)]
                } else {
                    Vec::new()
                };
            }
            if !(1..=233).contains(&channel) || !(channel - 1).is_multiple_of(4) {
                return Vec::new();
            }
            // Fifty-nine 20 MHz channels, 5945..7125 MHz. A bonded channel is
            // `count` of them starting at `start`, and must fit in the band.
            const SLOTS: u32 = 59;
            let idx = (channel - 1) / 4;
            let block = |start: u32, count: u32| {
                (start + count <= SLOTS).then(|| (5945 + start * 20, 5945 + (start + count) * 20))
            };
            let aligned = |count: u32| block(idx / count * count, count);
            match bw_mhz {
                20 => aligned(1).into_iter().collect(),
                40 => aligned(2).into_iter().collect(),
                80 => aligned(4).into_iter().collect(),
                160 => aligned(8).into_iter().collect(),
                // Two overlapping plans: 320 MHz-1 blocks start at slots
                // 0/16/32, 320 MHz-2 blocks at 8/24/40. Most primaries sit in
                // one block of each.
                320 => {
                    let second = (idx >= 8).then(|| block((idx - 8) / 16 * 16 + 8, 16));
                    aligned(16).into_iter().chain(second.flatten()).collect()
                }
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

/// 802.11 occupied frequency range `(low_mhz, high_mhz)` for a channel and
/// bandwidth, resolved with optional `center_freq_mhz` (e.g. `stat/rogueap`
/// `center_freq`) and `extchannel` (e.g. `radio_table_stats[].extchannel`).
///
/// The answer is always one of the legal channelizations for that primary
/// channel (see `channelizations`), or `None`:
///
/// - **A reported centre frequency must be the centre of a legal
///   channelization.** A row whose `center_freq` does not fit its channel and
///   width is contradictory — either field may be the stale one — and is
///   refused, not repaired. Measured on live captures: about 1% of
///   `stat/rogueap` rows are like this, for example `channel = 6` with the
///   centre of channel 11, or a 40 MHz row whose centre is its own primary.
///   That `center_freq` is the centre of the whole bonded channel is itself
///   Measured (1,475 of 1,485 sampled 2.4 GHz 40 MHz rows that carried one). Firmware that reports the primary
///   channel's centre there would have its bonded rows refused; the rules
///   that call this count refused rows, so that would show as unplaced
///   sightings, not as a quiet neighborhood.
/// - **Without a centre**, `extchannel` (`1` above, `-1` below) selects the
///   2.4 GHz 40 MHz side. Otherwise the range is returned only when exactly
///   one channelization is legal: 2.4 GHz channels 5..=9 at 40 MHz, and most
///   6 GHz primaries at 320 MHz, have two and yield `None`.
/// - **Without a band**, only a centre frequency can name one. A channel
///   number cannot: 1, 5, 9, 13 and 149..=177 exist in 6 GHz as well.
pub fn channel_freq_range_mhz_resolved(
    band: Option<&str>,
    channel: u32,
    bw_mhz: u32,
    center_freq_mhz: Option<u32>,
    extchannel: Option<i32>,
) -> Option<(u32, u32)> {
    let band = match band {
        Some(named) => canonical_band(named)?,
        None => band_of_frequency_mhz(center_freq_mhz?)?,
    };
    let mut candidates = channelizations(band, channel, bw_mhz);

    if let Some(center) = center_freq_mhz {
        return candidates
            .into_iter()
            // Halve the small side: doubling a `center_freq` near the top
            // of `u32` would wrap into a match. `lo + hi` is even, since the
            // two differ by an even width.
            .find(|(lo, hi)| (lo + hi) / 2 == center);
    }
    if band == "ng" && bw_mhz == 40 {
        // The primary 20 MHz channel is the low end of an "above" pair and
        // the high end of a "below" pair.
        let (primary_lo, primary_hi) = *channelizations(band, channel, 20).first()?;
        match extchannel {
            Some(1) => return candidates.into_iter().find(|(lo, _)| *lo == primary_lo),
            Some(-1) => return candidates.into_iter().find(|(_, hi)| *hi == primary_hi),
            _ => {}
        }
    }
    // Exactly one legal answer, or none is given.
    let only = candidates.pop()?;
    candidates.is_empty().then_some(only)
}

/// 802.11 occupied frequency range `(low_mhz, high_mhz)` for a channel and
/// bandwidth when neither `center_freq_mhz` nor `extchannel` is supplied.
///
/// Delegates to [`channel_freq_range_mhz_resolved`] with `(None, None)`.
pub fn channel_freq_range_mhz(band: Option<&str>, channel: u32, bw_mhz: u32) -> Option<(u32, u32)> {
    channel_freq_range_mhz_resolved(band, channel, bw_mhz, None, None)
}

/// Strict spectral overlap between two `[low_mhz, high_mhz]` frequency intervals.
/// Adjacent intervals sharing only an edge (e.g. `5250`) do NOT overlap.
pub fn ranges_overlap(a: (u32, u32), b: (u32, u32)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// The controller's own application version from `stat/sysinfo`.
///
/// `None` when the surface is absent, `data` is empty, or `version` is
/// missing/empty — a header must not claim a version it did not read (rule 3).
pub fn controller_version(responses: &Map<String, Value>) -> Option<String> {
    let rows = data_rows(responses.get("stat_sysinfo")?)?;
    let first = rows.first()?;
    str_field(first, "version").filter(|s| !s.is_empty())
}

/// Normalized device MAC -> non-empty display `name`, from `stat/device`.
/// Best-effort: absent surface yields an empty map; unnamed devices are omitted
/// rather than fabricated.
pub fn device_display_names(responses: &Map<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(rows) = responses.get("stat_device").and_then(data_rows) else {
        return out;
    };
    for row in rows {
        let Some(mac) = mac_field(row, "mac") else {
            continue;
        };
        if let Some(name) = str_field(row, "name").filter(|s| !s.is_empty()) {
            out.insert(mac, name);
        }
    }
    out
}

/// Normalized client MAC -> non-empty display `name` (falling back to
/// `hostname`), from `stat/sta`.
///
/// In the vendor's own order of specificity: operator-assigned `name` beats
/// DHCP `hostname`; `oui` is a manufacturer, not a name, so it is never used.
/// UniFi also emits literal `"?"` for unknown hostnames — skipped as absent.
pub fn client_display_names(responses: &Map<String, Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(rows) = responses.get("stat_sta").and_then(data_rows) else {
        return out;
    };
    for row in rows {
        let Some(mac) = mac_field(row, "mac") else {
            continue;
        };
        let label = ["name", "hostname"]
            .iter()
            .find_map(|k| str_field(row, k).filter(|s| !s.is_empty() && s != "?"));
        if let Some(l) = label {
            out.insert(mac, l);
        }
    }
    out
}

fn radio_config(row: &Value) -> RadioConfig {
    RadioConfig {
        name: str_field(row, "name"),
        band: str_field(row, "radio"),
        channel: channel_setting(row.get("channel")),
        width_mhz: u16_field(row, "ht"),
        tx_power_mode: str_field(row, "tx_power_mode"),
        max_txpower: f64_field(row, "max_txpower").map(Dbm::new),
        antenna_gain: f64_field(row, "antenna_gain").map(Db::new),
        nss: u64_field(row, "nss"),
        min_rssi_enabled: bool_field(row, "min_rssi_enabled"),
        min_rssi: f64_field(row, "min_rssi").map(Dbm::new),
    }
}

fn radio_stats(row: &Value) -> RadioStats {
    RadioStats {
        name: str_field(row, "name"),
        band: str_field(row, "radio"),
        channel: u16_field(row, "channel"),
        width_mhz: u16_field(row, "bw"),
        cu_total: f64_field(row, "cu_total").map(Percent::new),
        cu_self_rx: f64_field(row, "cu_self_rx").map(Percent::new),
        cu_self_tx: f64_field(row, "cu_self_tx").map(Percent::new),
        tx_retries_pct: f64_field(row, "tx_retries_pct").map(Percent::new),
        // `-1` is the vendor sentinel for absent/unknown satisfaction -> None.
        satisfaction: f64_field(row, "satisfaction")
            .filter(|v| *v >= 0.0)
            .map(Percent::new),
        num_sta: u64_field(row, "num_sta"),
        state: str_field(row, "state"),
        tx_power: f64_field(row, "tx_power").map(Dbm::new),
        gain: f64_field(row, "gain").map(Db::new),
        extchannel: i32_field(row, "extchannel"),
    }
}

fn device_ref(device_row: &Value) -> Option<DeviceRef> {
    let mac = mac_field(device_row, "mac")?;
    Some(DeviceRef {
        mac,
        name: str_field(device_row, "name"),
        model: str_field(device_row, "model"),
        uplink_type: device_row
            .get("uplink")
            .and_then(|u| u.get("type"))
            .and_then(Value::as_str)
            .map(String::from),
        uplink_channel: device_row
            .get("uplink")
            .and_then(|u| u.get("channel"))
            .and_then(Value::as_u64)
            .and_then(|v| u16::try_from(v).ok()),
        uplink_ap_mac: mac_field(device_row, "uplink_ap_mac"),
    })
}

fn vap_telemetry(device: DeviceRef, row: &Value) -> VapTelemetry {
    // Negative `dns_avg_latency` (Measured: `-1` on two access points' wifi0) is
    // a vendor sentinel for NOT MEASURED -> decode to `None` (Rule 3).
    let dns_avg_latency_ms = row.get("dns_avg_latency").and_then(|v| {
        if let Some(signed) = v.as_i64() {
            if signed < 0 {
                None
            } else {
                u64::try_from(signed).ok()
            }
        } else {
            v.as_u64()
        }
    });
    VapTelemetry {
        device,
        bssid: mac_field(row, "bssid"),
        essid: str_field(row, "essid"),
        radio_name: str_field(row, "radio_name"),
        band: str_field(row, "radio"),
        num_sta: u64_field(row, "num_sta"),
        dns_avg_latency_ms,
        tx_latency: row
            .get("wifi_tx_latency_mov")
            .and_then(Value::as_object)
            .map(vap_tx_latency),
        reasons_bar_chart: bar_chart(row, "reasons_bar_chart"),
        anomalies_bar_chart: bar_chart(row, "anomalies_bar_chart"),
    }
}

fn vap_tx_latency(obj: &Map<String, Value>) -> VapTxLatency {
    let get_u64 = |k: &str| obj.get(k).and_then(Value::as_u64);
    VapTxLatency {
        avg: get_u64("avg"),
        min: get_u64("min"),
        max: get_u64("max"),
        total: get_u64("total"),
        total_count: get_u64("total_count"),
    }
}

fn bar_chart(row: &Value, key: &str) -> Option<BTreeMap<String, u64>> {
    let obj = row.get(key)?.as_object()?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        if let Some(count) = v.as_u64() {
            out.insert(k.clone(), count);
        }
    }
    Some(out)
}

fn lldp_neighbor(row: &Value) -> LldpNeighbor {
    LldpNeighbor {
        local_port_idx: u64_field(row, "local_port_idx").filter(|&p| p >= 1),
        local_port_name: str_field(row, "local_port_name"),
        chassis_id: mac_field(row, "chassis_id").filter(|s| !s.is_empty()),
        port_id: str_field(row, "port_id"),
        is_wired: bool_field(row, "is_wired"),
    }
}

fn port_link(row: &Value) -> PortLink {
    PortLink {
        port_idx: u64_field(row, "port_idx"),
        name: str_field(row, "name"),
        up: bool_field(row, "up"),
        speed_mbps: u64_field(row, "speed"),
        rx_errors: u64_field(row, "rx_errors"),
        tx_errors: u64_field(row, "tx_errors"),
        rx_dropped: u64_field(row, "rx_dropped"),
        tx_dropped: u64_field(row, "tx_dropped"),
        link_down_count: u64_field(row, "link_down_count"),
        stp_state: str_field(row, "stp_state"),
        stp_state_changes: stp_change_sum(row, "stp_state_change_count"),
        poe_enable: bool_field(row, "poe_enable"),
        poe_good: bool_field(row, "poe_good"),
        poe_power_watts: f64_or_str_field(row, "poe_power"),
    }
}

/// Total STP state changes across a port's spanning-tree instances.
///
/// This is a counter that rules difference between snapshots, so it is a
/// total only when every instance contributed. If any entry lacks a usable
/// `change_count`, or the sum would overflow, the result is `None`: a partial
/// sum that later becomes complete would look like transitions that never
/// happened. An empty list is `None` as well — there is nothing to total.
fn stp_change_sum(row: &Value, key: &str) -> Option<u64> {
    let entries = array_field(row, key)?;
    if entries.is_empty() {
        return None;
    }
    entries.iter().try_fold(0u64, |sum, entry| {
        sum.checked_add(u64_field(entry, "change_count")?)
    })
}

fn wlan_config(row: &Value) -> WlanConfig {
    let wlan_bands = array_field(row, "wlan_bands").map(|arr| {
        arr.iter()
            .filter_map(|v| v.as_str().map(String::from))
            .collect()
    });
    WlanConfig {
        id: str_field(row, "_id"),
        name: str_field(row, "name"),
        enabled: bool_field(row, "enabled"),
        is_guest: bool_field(row, "is_guest"),
        wlan_band: str_field(row, "wlan_band"),
        wlan_bands,
        dtim_mode: str_field(row, "dtim_mode"),
        dtim_ng: u64_field(row, "dtim_ng"),
        dtim_na: u64_field(row, "dtim_na"),
        dtim_6e: u64_field(row, "dtim_6e"),
        minrate_ng_enabled: bool_field(row, "minrate_ng_enabled"),
        minrate_ng_data_rate_kbps: u64_field(row, "minrate_ng_data_rate_kbps"),
        minrate_na_enabled: bool_field(row, "minrate_na_enabled"),
        minrate_na_data_rate_kbps: u64_field(row, "minrate_na_data_rate_kbps"),
        bss_transition: bool_field(row, "bss_transition"),
        rrm_enabled: bool_field(row, "rrm_enabled"),
        fast_roaming_enabled: bool_field(row, "fast_roaming_enabled"),
        pmf_mode: str_field(row, "pmf_mode"),
        wpa_mode: str_field(row, "wpa_mode"),
        wpa3_support: bool_field(row, "wpa3_support"),
        wpa3_transition: bool_field(row, "wpa3_transition"),
        roaming_assistant_ng_enabled: bool_field(row, "roaming_assistant_ng_enabled"),
        roaming_assistant_ng_rssi: f64_field(row, "roaming_assistant_ng_rssi").map(Dbm::new),
        roaming_assistant_na_enabled: bool_field(row, "roaming_assistant_na_enabled"),
        roaming_assistant_na_rssi: f64_field(row, "roaming_assistant_na_rssi").map(Dbm::new),
        roaming_assistant_6e_enabled: bool_field(row, "roaming_assistant_6e_enabled"),
        roaming_assistant_6e_rssi: f64_field(row, "roaming_assistant_6e_rssi").map(Dbm::new),
        mcastenhance_enabled: bool_field(row, "mcastenhance_enabled"),
        bc_filter_enabled: bool_field(row, "bc_filter_enabled"),
        proxy_arp: bool_field(row, "proxy_arp"),
        uapsd_enabled: bool_field(row, "uapsd_enabled"),
        mlo_enabled: bool_field(row, "mlo_enabled"),
    }
}

fn client_rf(row: &Value) -> ClientRf {
    let is_wired = bool_field(row, "is_wired");
    let direct_sw_mac = mac_field(row, "sw_mac").filter(|s| !s.is_empty());
    let direct_sw_port = u64_field(row, "sw_port").filter(|&p| p >= 1);
    let last_up_mac = mac_field(row, "last_uplink_mac").filter(|s| !s.is_empty());
    let last_up_port = u64_field(row, "last_uplink_remote_port").filter(|&p| p >= 1);
    // Keep `(sw_mac, sw_port)` coherent as a pair: never combine `sw_mac = B`
    // with `last_uplink_remote_port = 4` when `last_uplink_mac = A != B`, which
    // would fabricate an attachment `B#4` that neither source reported.
    let (sw_mac, sw_port) = match direct_sw_mac {
        Some(sw) => {
            let port = direct_sw_port.or_else(|| {
                if is_wired == Some(true) && last_up_mac.as_deref() == Some(sw.as_str()) {
                    last_up_port
                } else {
                    None
                }
            });
            (Some(sw), port)
        }
        None if is_wired == Some(true) => (last_up_mac, last_up_port),
        None => (None, None),
    };
    ClientRf {
        mac: mac_field(row, "mac"),
        name: str_field(row, "name"),
        is_wired,
        signal: f64_field(row, "signal").map(Dbm::new),
        rssi: f64_field(row, "rssi").map(Db::new),
        noise: f64_field(row, "noise").map(Dbm::new),
        tx_rate: f64_field(row, "tx_rate").map(Mbps::from_kbps),
        rx_rate: f64_field(row, "rx_rate").map(Mbps::from_kbps),
        radio_proto: str_field(row, "radio_proto"),
        band: str_field(row, "radio"),
        ap_mac: mac_field(row, "ap_mac"),
        channel: u16_field(row, "channel"),
        channel_width_mhz: u32_field(row, "channel_width")
            .or_else(|| u32_field(row, "channelWidth")),
        nss: u64_field(row, "nss"),
        essid: str_field(row, "essid"),
        hostname: str_field(row, "hostname"),
        satisfaction: f64_field(row, "satisfaction")
            .filter(|v| *v >= 0.0)
            .map(Percent::new),
        tx_retries: u64_field(row, "tx_retries"),
        wifi_tx_retries_pct: f64_field(row, "wifi_tx_retries_percentage").map(Percent::new),
        wifi_tx_dropped: u64_field(row, "wifi_tx_dropped"),
        tx_retry_burst_count: u64_field(row, "tx_retry_burst_count"),
        powersave_enabled: bool_field(row, "powersave_enabled"),
        fixed_ap_enabled: bool_field(row, "fixed_ap_enabled"),
        fixed_ap_mac: mac_field(row, "fixed_ap_mac"),
        roam_count: u64_field(row, "roam_count"),
        assoc_time: u64_field(row, "assoc_time").map(UnixSeconds),
        oui: str_field(row, "oui")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty()),
        sw_mac,
        sw_port,
        wired_rate_mbps: u64_field(row, "wired_rate_mbps"),
    }
}

/// Number when pinned, `"auto"` when controller-owned, anything else
/// preserved verbatim. `None` ⇐ key absent or JSON null only.
fn channel_setting(v: Option<&Value>) -> Option<ChannelSetting> {
    match v? {
        Value::Number(n) => n.as_u64().and_then(|c| u16::try_from(c).ok()).map_or_else(
            || Some(ChannelSetting::Unrecognized(n.to_string())),
            |c| Some(ChannelSetting::Pinned(c)),
        ),
        Value::String(s) if s == "auto" => Some(ChannelSetting::Auto),
        Value::String(s) => Some(ChannelSetting::Unrecognized(s.clone())),
        Value::Null => None,
        other => Some(ChannelSetting::Unrecognized(other.to_string())),
    }
}

// --- extraction primitives: absent-or-null ⇒ None; wrong TYPE also ⇒ None ---
// (A bool where a number belongs is undecodable; the verbatim raw remains in
// the snapshot for archaeology, and rules degrade via I15 rather than parse
// creatively.)

fn data_rows(body: &Value) -> Option<&Vec<Value>> {
    match body {
        Value::Object(m) => m.get("data")?.as_array(),
        Value::Array(a) => Some(a),
        _ => None,
    }
}

fn str_field(row: &Value, key: &str) -> Option<String> {
    row.get(key)?.as_str().map(String::from)
}

/// Normalize a MAC field via [`Mac::parse`], falling back to the trimmed raw
/// string if the vendor sends a non-MAC identifier so nothing silently drops.
fn mac_field(row: &Value, key: &str) -> Option<String> {
    let raw = row.get(key)?.as_str()?.trim();
    Some(match Mac::parse(raw) {
        Ok(mac) => mac.as_str().to_string(),
        Err(_) => raw.to_string(),
    })
}

fn bool_field(row: &Value, key: &str) -> Option<bool> {
    row.get(key)?.as_bool()
}

fn f64_field(row: &Value, key: &str) -> Option<f64> {
    row.get(key)?.as_f64()
}

fn f64_or_str_field(row: &Value, key: &str) -> Option<f64> {
    match row.get(key)? {
        Value::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        Value::String(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

fn u64_field(row: &Value, key: &str) -> Option<u64> {
    row.get(key)?.as_u64()
}

fn u32_field(row: &Value, key: &str) -> Option<u32> {
    u64_field(row, key).and_then(|v| u32::try_from(v).ok())
}

fn u16_field(row: &Value, key: &str) -> Option<u16> {
    u64_field(row, key).and_then(|v| u16::try_from(v).ok())
}

fn i32_field(row: &Value, key: &str) -> Option<i32> {
    row.get(key)?.as_i64().and_then(|v| i32::try_from(v).ok())
}

fn array_field<'v>(row: &'v Value, key: &str) -> Option<&'v Vec<Value>> {
    row.get(key)?.as_array()
}

fn health_field<'v>(row: &'v Value, key: &str) -> Option<&'v Value> {
    row.get(key)
        .filter(|v| !v.is_null())
        .or_else(|| row.get("extra").and_then(|e| e.get(key)))
}

fn health_str(row: &Value, key: &str) -> Option<String> {
    health_field(row, key)?.as_str().map(String::from)
}

fn health_f64(row: &Value, key: &str) -> Option<f64> {
    health_field(row, key)?.as_f64()
}

fn health_u64(row: &Value, key: &str) -> Option<u64> {
    health_field(row, key)?.as_u64()
}
