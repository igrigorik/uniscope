//! The transcripts in the documentation, generated and checked.
//!
//! The documents are README.md, everything under `docs/`, and the agent
//! skill under `skills/uniscope/` (found by walking those directories, so a
//! new page is covered without being listed anywhere). Every `console`
//! block in them holds the output of the real binary over a log this test
//! builds. The test fails when a block differs from what the current build
//! prints, so a transcript that has drifted from the tool is caught here.
//!
//! What is compared, exactly: each line with trailing spaces removed (tables
//! are padded, and editors strip the padding), and for `check`, whose output
//! is long, only the findings named in `EXCERPTS` plus a count of what was
//! left out.
//!
//! What this does and does not establish. Every `console` block is
//! regenerated and compared, so a block that differs from what the binary
//! prints fails the test, whether it drifted or was edited by hand. Two
//! further rules catch the ways a recording gets written outside one by
//! mistake. Fences must be three backticks at the start of a line, so that
//! every block can be found. And outside a `console` block no line of the
//! file may hold a dollar sign followed by white space or the end of the
//! line, which is what a pasted shell prompt looks like.
//!
//! That second rule reads the Markdown source, not what a browser renders.
//! It is a check against mistakes, not against an author set on faking
//! output: a prompt written as an HTML entity, split across tags, or with a
//! look-alike character passes. Prose is not checked either: a sentence or a
//! table that describes output is the author's word.
//!
//! The log is synthetic. A made-up controller (two access points, a switch, a
//! gateway, five clients) answers the collector's requests for a made-up
//! morning, 2026-09-01 02:00 to 05:15 UTC. Nothing in it was captured from a
//! network. Snapshots go through the library's own collection code and events
//! through its own sync; the prediction is recorded by the binary, with the
//! command the README shows.
//!
//! Two fields of each snapshot are pinned after collection, because they
//! would otherwise change the snapshot's hash on every run: `duration_ms`
//! (wall-clock time the collection took) and `collector` (which names the
//! git revision of the build).
//!
//! To look at the log yourself, keep it:
//!
//! ```sh
//! UNISCOPE_DEMO_DIR=/tmp/uniscope-demo cargo test --test doc_transcripts
//! uniscope inspect radios --data-dir /tmp/uniscope-demo
//! ```
//!
//! To rewrite the blocks, in every document, after a deliberate change in
//! output:
//!
//! ```sh
//! UNISCOPE_UPDATE_DOCS=1 cargo test --test doc_transcripts
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use uniscope::collect::{Fetcher, collect_snapshot_for_site, resolve_site};
use uniscope::events::{
    CollectorRun, EventStore, append_collector_run, backfill_category, backfill_endpoints,
    sync_events,
};
use uniscope::log::SnapshotStore;
use uniscope::registry::{Endpoint, EnvelopeShape};
use uniscope::ruleset::Ruleset;
use uniscope::transport::{FetchFailure, FetchOk, FetchResult};
use uniscope::types::Site;

mod common;

// ---------------------------------------------------------------------------
// The made-up morning
// ---------------------------------------------------------------------------

const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
/// 2026-09-01T00:00:00Z.
const MIDNIGHT: u64 = 1_788_220_800_000;

/// A time on the made-up morning, as epoch milliseconds.
const fn at(hour: u64, minute: u64) -> u64 {
    MIDNIGHT + hour * HOUR + minute * MINUTE
}

const SITE: &str = "default";
const OFFICE_AP: &str = "aa:bb:cc:dd:ee:01";
const HALLWAY_AP: &str = "aa:bb:cc:dd:ee:02";
const SWITCH: &str = "aa:bb:cc:dd:ee:03";
const GATEWAY: &str = "aa:bb:cc:dd:ee:04";
const PHONE: &str = "11:22:33:44:55:01";
const LAPTOP: &str = "11:22:33:44:55:02";
const TABLET: &str = "11:22:33:44:55:03";
const SPEAKER: &str = "11:22:33:44:55:04";
const DESKTOP: &str = "11:22:33:44:55:05";

/// Somebody pins the office access point's 2.4 GHz radio from channel 11 to
/// channel 6 in the console. The controller logs it.
const CHANNEL_PINNED_AT: u64 = at(2, 10);
/// The hallway access point's 2.4 GHz radio goes from 20 to 40 MHz, in an
/// hour when nobody touches the console. The controller logs nothing.
const WIDTH_CHANGED_AT: u64 = at(4, 20);
/// An unrelated change the evening before, so the controller's change log
/// reaches back past the morning.
const EARLIER_CHANGE_AT: u64 = MIDNIGHT - 4 * HOUR + 15 * MINUTE;

/// The phone walks back and forth between the two access points.
const ROAMS: [(u64, &str, &str, i64, i64); 6] = [
    (at(3, 5), OFFICE_AP, HALLWAY_AP, -76, -68),
    (at(3, 10), HALLWAY_AP, OFFICE_AP, -74, -70),
    (at(3, 15), OFFICE_AP, HALLWAY_AP, -75, -69),
    (at(3, 20), HALLWAY_AP, OFFICE_AP, -75, -69),
    (at(3, 25), OFFICE_AP, HALLWAY_AP, -77, -67),
    (at(3, 30), HALLWAY_AP, OFFICE_AP, -74, -70),
];

/// A controller that exists only in this file. What it answers depends on
/// one thing: what time it is when asked.
struct Controller {
    now_ms: u64,
}

impl Controller {
    fn office_channel_2g(&self) -> u64 {
        if self.now_ms < CHANNEL_PINNED_AT {
            11
        } else {
            6
        }
    }

    fn hallway_width_2g(&self) -> u64 {
        if self.now_ms < WIDTH_CHANGED_AT {
            20
        } else {
            40
        }
    }

    /// Share of the office access point's transmissions that were retries in
    /// the hour starting at `bucket_ms`: high on the crowded channel, lower
    /// after the move, in between during the hour the move happened.
    fn office_retry_pct(bucket_ms: u64) -> f64 {
        const BEFORE: [f64; 4] = [14.0, 15.0, 15.0, 16.0];
        if bucket_ms + HOUR <= CHANNEL_PINNED_AT {
            BEFORE[((bucket_ms / HOUR) % 4) as usize]
        } else if bucket_ms < CHANNEL_PINNED_AT {
            9.0
        } else {
            5.0
        }
    }

    fn devices(&self) -> Value {
        let office_channel = self.office_channel_2g();
        let hallway_width = self.hallway_width_2g();
        let uptime = (self.now_ms - (MIDNIGHT - 9 * 24 * HOUR)) / 1000;
        let ap = |mac: &str, name: &str, ip: &str, uplink_speed: u64, cpu: &str, radios: Value| {
            let (config, stats) = (radios["config"].clone(), radios["stats"].clone());
            json!({
                "mac": mac, "name": name, "model": "AP-X", "type": "uap", "version": "1.2.3",
                "ip": ip, "state": 1, "adopted": true, "uptime": uptime,
                "uplink": {"type": "wire", "up": true, "speed": uplink_speed, "max_speed": 1000,
                           "uplink_mac": SWITCH},
                "system-stats": {"cpu": cpu, "mem": "41.0"},
                "radio_table": config, "radio_table_stats": stats,
                "port_table": [{"port_idx": 1, "name": "Port 1", "up": true, "speed": uplink_speed,
                                "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}]
            })
        };
        let radios = |channel_2g: Value,
                      width_2g: u64,
                      power_2g: u64,
                      channel_5g: Value,
                      operating_5g: u64,
                      power_5g: u64,
                      load: [u64; 6],
                      clients: [u64; 2]| {
            json!({
                "config": [
                    {"name": "wifi0", "radio": "ng", "channel": channel_2g, "ht": width_2g,
                     "tx_power_mode": "medium", "max_txpower": 22, "nss": 2,
                     "min_rssi_enabled": false},
                    {"name": "wifi1", "radio": "na", "channel": channel_5g, "ht": 80,
                     "tx_power_mode": "high", "max_txpower": 26, "nss": 2,
                     "min_rssi_enabled": false}
                ],
                "stats": [
                    {"name": "wifi0", "radio": "ng", "channel": channel_2g, "bw": width_2g,
                     "tx_power": power_2g, "cu_total": load[0], "cu_self_rx": load[1],
                     "cu_self_tx": load[2], "num_sta": clients[0], "satisfaction": 96,
                     "tx_retries_pct": 6.1, "state": "RUN"},
                    {"name": "wifi1", "radio": "na", "channel": operating_5g, "bw": 80,
                     "tx_power": power_5g, "cu_total": load[3], "cu_self_rx": load[4],
                     "cu_self_tx": load[5], "num_sta": clients[1], "satisfaction": 98,
                     "tx_retries_pct": 3.4, "state": "RUN"}
                ]
            })
        };
        json!({"meta": {"rc": "ok"}, "data": [
            ap(OFFICE_AP, "Office AP", "192.0.2.11", 1000, "7.5",
               radios(json!(office_channel), 20, 15, json!(44), 44, 22, [18, 6, 4, 12, 4, 3], [1, 2])),
            // The hallway access point's cable negotiates 100 Mbps on a gigabit port.
            ap(HALLWAY_AP, "Hallway AP", "192.0.2.12", 100, "9.0",
               radios(json!(1), hallway_width, 22, json!("auto"), 149, 26, [34, 6, 4, 10, 2, 2], [1, 0])),
            {"mac": SWITCH, "name": "Core Switch", "model": "SW-8", "type": "usw", "version": "2.0.1",
             "ip": "192.0.2.2", "state": 1, "adopted": true, "uptime": uptime,
             "uplink": {"type": "wire", "up": true, "speed": 1000, "max_speed": 1000,
                        "uplink_mac": GATEWAY},
             "system-stats": {"cpu": "3.0", "mem": "30.0"},
             "total_max_power": 60, "total_used_power": "11.4",
             "port_table": [
                {"port_idx": 1, "name": "Uplink", "up": true, "speed": 1000, "rx_errors": 0,
                 "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0, "stp_state": "forwarding",
                 "poe_enable": false},
                {"port_idx": 2, "name": "Office AP", "up": true, "speed": 1000, "rx_errors": 0,
                 "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0, "stp_state": "forwarding",
                 "poe_enable": true, "poe_good": true, "poe_power": "5.60"},
                {"port_idx": 3, "name": "Hallway AP", "up": true, "speed": 100, "rx_errors": 0,
                 "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0, "stp_state": "forwarding",
                 "poe_enable": true, "poe_good": true, "poe_power": "5.80"},
                {"port_idx": 4, "name": "Desktop", "up": true, "speed": 1000, "rx_errors": 0,
                 "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0, "stp_state": "forwarding",
                 "poe_enable": false}
             ]},
            {"mac": GATEWAY, "name": "Gateway", "model": "GW-1", "type": "ugw", "version": "3.1.0",
             "ip": "192.0.2.1", "state": 1, "adopted": true, "uptime": uptime,
             "uplink": {"type": "wire", "up": true, "speed": 1000, "max_speed": 1000},
             "system-stats": {"cpu": "12.0", "mem": "55.0"},
             "port_table": [
                {"port_idx": 1, "name": "WAN", "up": true, "speed": 1000, "rx_errors": 0,
                 "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0},
                {"port_idx": 2, "name": "LAN", "up": true, "speed": 1000, "rx_errors": 0,
                 "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0}
             ]}
        ]})
    }

    /// Where the phone is: on the office access point until its first roam,
    /// then wherever its latest roam took it.
    fn phone_ap(&self) -> &'static str {
        ROAMS
            .iter()
            .rev()
            .find(|(when, ..)| *when <= self.now_ms)
            .map_or(OFFICE_AP, |(_, _, to, ..)| *to)
    }

    fn clients(&self) -> Value {
        let wireless = |mac: &str,
                        name: &str,
                        ap: &str,
                        radio: &str,
                        channel: u64,
                        signal: i64,
                        rate_kbps: u64,
                        retries_pct: f64| {
            json!({
                "mac": mac, "name": name, "hostname": name, "is_wired": false, "ap_mac": ap,
                "essid": "example-wifi", "radio": radio, "channel": channel, "signal": signal,
                "noise": -95, "rssi": signal + 95, "rx_rate": rate_kbps, "tx_rate": rate_kbps,
                "nss": 2, "satisfaction": 97, "wifi_tx_retries_percentage": retries_pct,
                "assoc_time": (MIDNIGHT - 6 * HOUR) / 1000
            })
        };
        let phone_ap = self.phone_ap();
        let phone_channel = if phone_ap == OFFICE_AP { 44 } else { 149 };
        json!({"meta": {"rc": "ok"}, "data": [
            wireless(PHONE, "phone-1", phone_ap, "na", phone_channel, -70, 390_000, 4.0),
            wireless(LAPTOP, "laptop-1", OFFICE_AP, "na", 44, -58, 866_000, 2.5),
            wireless(TABLET, "tablet-1", OFFICE_AP, "ng", self.office_channel_2g(), -64, 144_000, 6.0),
            wireless(SPEAKER, "speaker-1", HALLWAY_AP, "ng", 1, -61, 72_000, 7.5),
            {"mac": DESKTOP, "name": "desktop-1", "hostname": "desktop-1", "is_wired": true,
             "sw_mac": SWITCH, "sw_port": 4}
        ]})
    }

    fn wlans() -> Value {
        json!({"meta": {"rc": "ok"}, "data": [{
            "_id": "wlan-1", "name": "example-wifi", "enabled": true, "is_guest": false,
            "wlan_band": "both", "wlan_bands": ["2g", "5g"], "security": "wpapsk",
            "wpa_mode": "wpa2", "wpa3_support": false, "wpa3_transition": false,
            "pmf_mode": "disabled", "bss_transition": true, "rrm_enabled": false,
            "fast_roaming_enabled": true, "dtim_mode": "default", "dtim_ng": 1, "dtim_na": 3,
            "dtim_6e": 3, "roaming_assistant_na_enabled": true, "roaming_assistant_na_rssi": -75,
            "minrate_ng_enabled": true, "minrate_ng_data_rate_kbps": 6000,
            "minrate_na_enabled": true, "minrate_na_data_rate_kbps": 6000,
            // Not a real passphrase. It is here so the test can check that
            // no report prints it.
            "x_passphrase": "example-passphrase-not-real"
        }]})
    }

    fn health() -> Value {
        json!({"meta": {"rc": "ok"}, "data": [
            {"subsystem": "wan", "status": "ok", "uptime_stats": {"WAN": {
                "availability": 100.0, "latency_average": 9, "time_period": 86400,
                "alerting_monitors": [{"availability": 100.0, "latency_average": 9,
                                       "target": "192.0.2.53", "type": "icmp"}]}}},
            {"subsystem": "www", "status": "ok", "latency": 9, "drops": 0,
             "xput_down": 480.0, "xput_up": 42.0, "speedtest_ping": 9,
             "speedtest_status": "Success"},
            {"subsystem": "wlan", "status": "ok"},
            {"subsystem": "lan", "status": "ok"}
        ]})
    }

    fn neighbors(&self) -> Value {
        let seen = self.now_ms / 1000;
        let bss = |heard_by: &str,
                   bssid: &str,
                   name: &str,
                   radio: &str,
                   channel: u64,
                   width: u64,
                   center: u64,
                   signal: i64| {
            json!({
                "ap_mac": heard_by, "bssid": bssid, "essid": name, "radio": radio, "band": radio,
                "channel": channel, "bw": width, "center_freq": center, "signal": signal,
                "noise": -95, "rssi": signal + 95, "age": 12, "is_unifi": false,
                "last_seen": seen
            })
        };
        json!({"meta": {"rc": "ok"}, "data": [
            bss(OFFICE_AP, "aa:11:22:00:00:01", "neighbor-a", "ng", 6, 20, 2437, -78),
            bss(HALLWAY_AP, "aa:11:22:00:00:02", "neighbor-b", "ng", 1, 20, 2412, -66),
            bss(HALLWAY_AP, "aa:11:22:00:00:03", "neighbor-c", "na", 157, 80, 5775, -84)
        ]})
    }

    /// Hourly rows the controller would hold for the requested window: one
    /// per access point per hour that has started.
    fn hourly_ap(&self, body: Option<&Value>) -> Value {
        let (start, end) = Self::window(body, self.now_ms);
        let mut rows = Vec::new();
        let mut bucket = start.div_ceil(HOUR) * HOUR;
        while bucket < end.min(self.now_ms) {
            for (ap, pct) in [
                (OFFICE_AP, Self::office_retry_pct(bucket)),
                (HALLWAY_AP, 5.5),
            ] {
                rows.push(json!({"ap": ap, "time": bucket, "tx_retries": pct * 1000.0,
                                 "wifi_tx_attempts": 100_000.0, "satisfaction": 97}));
            }
            bucket += HOUR;
        }
        json!({"meta": {"rc": "ok"}, "data": rows})
    }

    fn hourly_user(&self, body: Option<&Value>) -> Value {
        let (start, end) = Self::window(body, self.now_ms);
        let mut rows = Vec::new();
        let mut bucket = start.div_ceil(HOUR) * HOUR;
        while bucket < end.min(self.now_ms) {
            for (client, signal) in [(PHONE, -71), (LAPTOP, -58), (TABLET, -64), (SPEAKER, -61)] {
                rows.push(json!({"user": client, "time": bucket, "signal": signal}));
            }
            bucket += HOUR;
        }
        json!({"meta": {"rc": "ok"}, "data": rows})
    }

    fn window(body: Option<&Value>, now_ms: u64) -> (u64, u64) {
        let field = |name: &str| body.and_then(|b| b.get(name)).and_then(Value::as_u64);
        (
            field("start").unwrap_or(now_ms - 24 * HOUR),
            field("end").unwrap_or(now_ms),
        )
    }

    /// Everything in the controller's event feed for the whole morning.
    fn feed() -> Vec<Value> {
        let admin_event = |when: u64, id: &str, activity: &str| {
            json!({"id": id, "timestamp": when, "key": "MADE_CHANGES_ONE_SETTING_OBJECT",
                   "parameters": {"ADMIN": "admin", "ADMIN_ACTIVITY_ID": activity}})
        };
        let name_of = |mac: &str| {
            if mac == OFFICE_AP {
                "Office AP"
            } else {
                "Hallway AP"
            }
        };
        let mut rows = vec![
            admin_event(EARLIER_CHANGE_AT, "ev-001", "act-001"),
            admin_event(CHANNEL_PINNED_AT, "ev-002", "act-002"),
        ];
        for (n, (when, from, to, before, after)) in ROAMS.iter().enumerate() {
            rows.push(json!({
                "id": format!("ev-1{n:02}"), "timestamp": when, "key": "CLIENT_ROAMED_2",
                "parameters": {
                    "CLIENT": {"id": PHONE, "name": "phone-1"},
                    "DEVICE_FROM": {"id": from, "name": name_of(from)},
                    "DEVICE_TO": {"id": to, "name": name_of(to)},
                    "PREVIOUS_SIGNAL_STRENGTH": {"name": before.to_string()},
                    "SIGNAL_STRENGTH": {"name": after.to_string()}
                }
            }));
        }
        rows
    }

    /// The controller's field-level change log. The width change on the
    /// hallway access point is deliberately not in it.
    fn admin_activity() -> Vec<Value> {
        vec![
            json!({"id": "act-001", "timestamp": EARLIER_CHANGE_AT,
                   "key": "MADE_CHANGES_ONE_SETTING_OBJECT", "admin": {"name": "admin"},
                   "parameters": {"DEVICE": {"id": SWITCH, "name": "Core Switch"}},
                   "updates": [{"property_path": "led_override", "old_value": "default",
                                "new_value": "on", "type": "UPDATE"}]}),
            json!({"id": "act-002", "timestamp": CHANNEL_PINNED_AT,
                   "key": "MADE_CHANGES_ONE_SETTING_OBJECT", "admin": {"name": "admin"},
                   "parameters": {"DEVICE": {"id": OFFICE_AP, "name": "Office AP"}},
                   "updates": [{"property_path": "radio_table[wifi0].channel", "old_value": 11,
                                "new_value": 6, "type": "UPDATE"}]}),
        ]
    }

    /// One page of a log, newest first, holding only what has happened by now.
    fn page(&self, rows: Vec<Value>, body: Option<&Value>) -> Value {
        let field = |name: &str| body.and_then(|b| b.get(name)).and_then(Value::as_u64);
        let (number, size) = (
            field("pageNumber").unwrap_or(0),
            field("pageSize").unwrap_or(100),
        );
        let mut happened: Vec<Value> = rows
            .into_iter()
            .filter(|row| {
                row["timestamp"]
                    .as_u64()
                    .is_some_and(|when| when <= self.now_ms)
            })
            .collect();
        happened.sort_by_key(|row| std::cmp::Reverse(row["timestamp"].as_u64()));
        let total = happened.len();
        let slice: Vec<Value> = happened
            .into_iter()
            .skip((number * size) as usize)
            .take(size as usize)
            .collect();
        json!({"data": slice, "totalElements": total})
    }

    fn answer(&self, endpoint: &Endpoint, body: Option<&Value>) -> Result<Value, String> {
        Ok(match endpoint {
            Endpoint::SelfSites => json!({"meta": {"rc": "ok"},
                                          "data": [{"name": SITE, "desc": "Example Site"}]}),
            Endpoint::StatDevice => self.devices(),
            Endpoint::StatSta => self.clients(),
            Endpoint::StatHealth => Self::health(),
            Endpoint::StatRogueAp => self.neighbors(),
            Endpoint::RestWlanConf => Self::wlans(),
            Endpoint::RestNetworkConf => json!({"meta": {"rc": "ok"}, "data": [
                {"_id": "net-1", "name": "Default", "purpose": "corporate", "vlan_enabled": false}
            ]}),
            // The collector keeps the optimizer's row and drops the rest.
            Endpoint::GetSetting => json!({"meta": {"rc": "ok"}, "data": [
                {"key": "radio_ai", "enabled": false, "auto_enabled": false},
                {"key": "mgmt", "x_ssh_password": "example-password-not-real"}
            ]}),
            Endpoint::StatSysinfo => {
                json!({"meta": {"rc": "ok"}, "data": [{"version": "10.5.67"}]})
            }
            Endpoint::ReportHourlyAp => self.hourly_ap(body),
            Endpoint::ReportHourlyUser => self.hourly_user(body),
            Endpoint::SystemLogAll => self.page(Self::feed(), body),
            Endpoint::SystemLogAdminActivity => self.page(Self::admin_activity(), body),
            Endpoint::SystemLogDeviceAlert => self.page(Vec::new(), body),
            other => {
                return Err(format!(
                    "the made-up controller has no answer for {}",
                    other.name()
                ));
            }
        })
    }

    fn respond(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
        match self.answer(endpoint, body) {
            Ok(answer) => {
                let rows = match endpoint.envelope() {
                    EnvelopeShape::V1MetaData
                    | EnvelopeShape::V2Paged
                    | EnvelopeShape::IntegrationPaged => {
                        answer.get("data").and_then(Value::as_array)
                    }
                    EnvelopeShape::V2Bare => answer.as_array(),
                };
                Ok(Box::new(FetchOk {
                    endpoint: endpoint.name(),
                    method: endpoint.method(),
                    path: endpoint.path(site),
                    envelope: endpoint.envelope(),
                    rows: rows.map(|r| r.len() as u64),
                    latency_ms: Some(12),
                    fetched_at_ms: Some(self.now_ms),
                    body: answer,
                }))
            }
            Err(error) => Err(Box::new(FetchFailure {
                endpoint: endpoint.name(),
                method: endpoint.method(),
                path: endpoint.path(site),
                latency_ms: Some(12),
                fetched_at_ms: Some(self.now_ms),
                error,
            })),
        }
    }
}

impl Fetcher for Controller {
    fn fetch(&self, endpoint: &Endpoint, site: &Site, body: Option<&Value>) -> FetchResult {
        self.respond(endpoint, site, body)
    }

    fn list_sites(&self) -> FetchResult {
        self.respond(&Endpoint::SelfSites, &Site::pre_resolution(), None)
    }
}

// ---------------------------------------------------------------------------
// Collecting the morning into a log
// ---------------------------------------------------------------------------

/// `collect --snapshot` at `now_ms`, with the two volatile header fields pinned.
fn snapshot(root: &Path, staging: &Path, ruleset: &Ruleset, now_ms: u64) {
    let controller = Controller { now_ms };
    let (site, sites) = resolve_site(&controller, None).expect("one site");
    let once = staging.join(now_ms.to_string());
    collect_snapshot_for_site(
        &controller,
        "https://192.0.2.1",
        &site,
        Some(sites),
        &once,
        Some(now_ms),
        ruleset,
    )
    .expect("collection succeeds");
    let collected = SnapshotStore::open_readonly(&once, SITE).expect("staging store");
    let listing = collected.list().expect("staging listing");
    assert_eq!(listing.snapshots.len(), 1, "one collection, one snapshot");
    let mut snapshot = collected
        .load(&listing.snapshots[0])
        .expect("snapshot loads");
    snapshot.duration_ms = 240;
    snapshot.collector = "synthetic".to_string();
    SnapshotStore::open(root, SITE)
        .expect("log store")
        .append(&snapshot, ruleset)
        .expect("snapshot appended");
}

/// `collect --events` at `now_ms`: the feed, then the two field-detail logs.
fn events(root: &Path, now_ms: u64) {
    let controller = Controller { now_ms };
    let (site, _) = resolve_site(&controller, None).expect("one site");
    let store = EventStore::open(root, SITE).expect("event store");
    sync_events(&controller, &site, &store, Some(now_ms)).expect("feed syncs");
    for endpoint in backfill_endpoints() {
        backfill_category(&controller, &site, &store, &endpoint, Some(now_ms))
            .expect("field detail syncs");
    }
}

fn record_run(root: &Path, now_ms: u64, mode: &str) {
    let run = CollectorRun {
        ts_ms: Some(now_ms),
        mode: mode.to_string(),
        ok: true,
        error: None,
    };
    append_collector_run(&root.join("sites").join(SITE), &run).expect("run recorded");
}

/// The first collection, by hand, at 02:00.
fn collect_first_run(root: &Path, staging: &Path, ruleset: &Ruleset) {
    snapshot(root, staging, ruleset, at(2, 0));
    events(root, at(2, 0));
    record_run(root, at(2, 0), "snapshot+events");
}

/// The rest of the morning on the schedule the README suggests: a snapshot
/// on the hour, events every fifteen minutes, through 05:15.
fn collect_on_schedule(root: &Path, staging: &Path, ruleset: &Ruleset) {
    let mut now_ms = at(2, 15);
    while now_ms <= at(5, 15) {
        if now_ms.is_multiple_of(HOUR) {
            snapshot(root, staging, ruleset, now_ms);
            record_run(root, now_ms, "snapshot");
        }
        events(root, now_ms);
        record_run(root, now_ms, "events");
        now_ms += 15 * MINUTE;
    }
}

/// The prediction the README walks through, as command-line arguments.
fn prediction_args() -> Vec<String> {
    [
        "--hypothesis",
        "Pinning Office AP 2.4 GHz from ch 11 to ch 6 will reduce median TX retries below 10%",
        "--claim-surface",
        "stat_device",
        "--claim-entity",
        OFFICE_AP,
        "--claim-path",
        "radio_table[wifi0].channel",
        "--expect-metric",
        "ap.tx_retry_pct",
        "--expect-subject",
        OFFICE_AP,
        "--expect-stat",
        "median",
        "--expect-below",
        "10",
        "--expect-min-samples",
        "2",
        "--by",
        "3h",
    ]
    .map(String::from)
    .to_vec()
}

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn uniscope(root: &Path, args: &[&str]) -> Run {
    let out = common::uniscope()
        .args(args)
        .arg("--data-dir")
        .arg(root)
        // `doctor` reports whether a key is available. This one opens nothing.
        .env("UNIFI_API_KEY", "example-key-not-real")
        .output()
        .expect("binary runs");
    Run {
        code: out.status.code(),
        stdout: String::from_utf8(out.stdout).expect("utf-8 stdout"),
        stderr: String::from_utf8(out.stderr).expect("utf-8 stderr"),
    }
}

/// Build the whole log under `root`.
fn build_log(root: &Path) {
    let ruleset = Ruleset::embedded().expect("shipped default parses");
    let staging = common::unique_scratch("readme-staging");
    collect_first_run(root, &staging, &ruleset);

    // The prediction is written down before the change it is about.
    let mut dry_run = vec!["predict".to_string(), "--dry-run".to_string()];
    dry_run.extend(prediction_args());
    let dry_run: Vec<&str> = dry_run.iter().map(String::as_str).collect();
    let preview = uniscope(root, &dry_run);
    assert_eq!(preview.code, Some(0), "{}", preview.stderr);
    let ledger = root.join("sites").join(SITE).join("ledger.jsonl");
    assert!(!ledger.exists(), "--dry-run wrote the ledger");
    let mut record = vec!["predict".to_string()];
    record.extend(prediction_args());
    let record: Vec<&str> = record.iter().map(String::as_str).collect();
    let recorded = uniscope(root, &record);
    assert_eq!(recorded.code, Some(0), "{}", recorded.stderr);
    assert!(ledger.exists(), "predict did not write the ledger");

    collect_on_schedule(root, &staging, &ruleset);
    fs::remove_dir_all(&staging).ok();
}

// ---------------------------------------------------------------------------
// README.md
// ---------------------------------------------------------------------------

const FENCE: &str = "```";
const PROMPT: &str = "$ uniscope ";

/// Commands whose output is too long to print whole. Only the blocks of
/// output (separated by blank lines) that start with one of these prefixes
/// are shown; what is left out is counted in the transcript itself.
const EXCERPTS: &[(&str, &[&str])] = &[
    // The reference page: the header a reader is told how to read, two
    // findings and one refusal.
    (
        "check --severity warn",
        &[
            "log: ",
            "not evaluated on this log",
            "WARN   ap_health.uplink_speed_below_max",
            "WARN   roaming.client_ping_pong",
            "INDET  ap_health.cpu_elevated_above_baseline",
        ],
    ),
    // The README: one finding and one refusal.
    (
        "check --since 7d --severity warn",
        &[
            "WARN   roaming.client_ping_pong",
            "INDET  ap_health.cpu_elevated_above_baseline",
        ],
    ),
    // Without the list of every address that did not move.
    (
        "history",
        &[
            "4 snapshots",
            "stat_device[Office AP].radio_table[wifi0].channel",
        ],
    ),
];

/// Text placed in the README by a person, which must not reach any report.
const NEVER_PRINTED: [&str; 2] = ["example-passphrase-not-real", "example-password-not-real"];

fn excerpt(stdout: &str, keep: &[&str]) -> String {
    let omission = |count: usize| format!("… ({count} more block(s) of output not shown here) …");
    let blocks: Vec<&str> = stdout.trim_end().split("\n\n").collect();
    for prefix in keep {
        let matches = blocks.iter().filter(|b| b.starts_with(prefix)).count();
        assert_eq!(
            matches, 1,
            "the excerpt asks for a block starting {prefix:?}; the output has {matches}"
        );
    }
    let (mut shown, mut skipped) = (Vec::new(), 0usize);
    for block in blocks {
        if keep.iter().any(|prefix| block.starts_with(prefix)) {
            if skipped > 0 {
                shown.push(omission(skipped));
                skipped = 0;
            }
            shown.push(block.to_string());
        } else {
            skipped += 1;
        }
    }
    if skipped > 0 {
        shown.push(omission(skipped));
    }
    shown.join("\n\n")
}

/// What the README should show for one command: the prompt line, then the
/// output. Trailing spaces are dropped from every line, since table rows are
/// padded and editors strip that padding.
fn transcript_of(root: &Path, command: &str) -> String {
    // Arguments are split on spaces, which is only what a shell does when
    // nothing is quoted or escaped.
    assert!(
        !command.contains(['"', '\'', '\\', '`', '$', '|', '>', '<', ';', '&', '*']),
        "a transcript command uses shell syntax this test does not interpret: {command}"
    );
    let args: Vec<&str> = command.split_whitespace().collect();
    let run = uniscope(root, &args);
    // 1 is a report with something in it (a warning, a change); 2 is a failure.
    assert!(
        matches!(run.code, Some(0 | 1)),
        "`uniscope {command}` exited {:?}: {}",
        run.code,
        run.stderr
    );
    assert_eq!(run.stderr, "", "`uniscope {command}` wrote to stderr");
    for secret in NEVER_PRINTED {
        assert!(
            !run.stdout.contains(secret),
            "`uniscope {command}` printed a stored secret"
        );
    }
    let body = match EXCERPTS.iter().find(|(name, _)| *name == command) {
        Some((_, keep)) => excerpt(&run.stdout, keep),
        None => run.stdout.trim_end().to_string(),
    };
    format!("{PROMPT}{command}\n{body}")
        .lines()
        .map(str::trim_end)
        .collect::<Vec<_>>()
        .join("\n")
}

/// Why a document cannot be checked as written, if it cannot: the first line
/// that could show a recording this test would not find. `name` is the
/// document's path, for the message.
///
/// - Three backticks or three tildes anywhere on a line must be a plain
///   fence: at the left margin, followed by nothing or by a lowercase word.
///   That rules out indented, quoted, nested, tilde and longer fences with
///   one rule.
/// - Outside a `console` block no line of the source may hold a dollar sign
///   followed by white space or the end of the line, whatever markup
///   surrounds it. `$(...)` and `$NAME` are not prompts and are allowed.
fn doc_form_error(name: &str, text: &str) -> Option<String> {
    let mut open: Option<&str> = None;
    for (index, line) in text.lines().enumerate() {
        let fail = |what: &str| Some(format!("{name} line {}: {what}", index + 1));
        if line.contains(FENCE) || line.contains("~~~") {
            let Some(word) = line.strip_prefix(FENCE) else {
                return fail(
                    "a code fence that is not three backticks at the left margin. Use plain \
                     fences, so that every block can be found and checked",
                );
            };
            match open {
                Some(_) if word.is_empty() => open = None,
                Some(_) => {
                    return fail("a closing fence must be three backticks and nothing else");
                }
                None if !word.chars().all(|c| c.is_ascii_lowercase()) => {
                    return fail("a fence may be followed only by one lowercase word");
                }
                None => open = Some(word),
            }
        } else if open != Some("console") && holds_a_prompt(line) {
            return fail(
                "a `$` prompt outside a generated block. Show commands without a prompt, \
                 or make the block a generated ```console transcript; see \
                 tests/doc_transcripts.rs",
            );
        }
    }
    open.map(|_| format!("{name}: a code fence that is never closed"))
}

/// Whether a line holds a dollar sign followed by white space or by nothing.
fn holds_a_prompt(line: &str) -> bool {
    line.match_indices('$').any(|(at, _)| {
        line[at + 1..]
            .chars()
            .next()
            .is_none_or(char::is_whitespace)
    })
}

/// A document with every transcript block rebuilt from the binary's output,
/// and how many blocks it has. Everything outside those blocks is copied
/// unchanged.
///
/// Panics when `doc_form_error` finds something it would not regenerate.
fn with_fresh_transcripts(name: &str, text: &str, root: &Path) -> (String, usize) {
    if let Some(error) = doc_form_error(name, text) {
        panic!("{error}");
    }
    let lines: Vec<&str> = text.lines().collect();
    let mut out: Vec<String> = Vec::new();
    let (mut i, mut blocks) = (0, 0);
    while i < lines.len() {
        out.push(lines[i].to_string());
        i += 1;
        if lines[i - 1] != "```console" {
            continue;
        }
        // The form check has established that the block is closed.
        let end = (i..lines.len())
            .find(|&j| lines[j] == FENCE)
            .expect("a console block is closed");
        let commands: Vec<&str> = lines[i..end]
            .iter()
            .filter_map(|l| l.strip_prefix(PROMPT))
            .collect();
        assert!(
            !commands.is_empty(),
            "{name} line {i}: a transcript with no command"
        );
        let fresh: Vec<String> = commands.iter().map(|c| transcript_of(root, c)).collect();
        out.push(fresh.join("\n\n"));
        out.push(FENCE.to_string());
        blocks += 1;
        i = end + 1;
    }
    (out.join("\n") + "\n", blocks)
}

/// Every Markdown file under `dir`, recursively.
fn markdown_under(dir: &Path, found: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    for entry in entries {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            markdown_under(&path, found);
        } else if path.extension().is_some_and(|e| e == "md") {
            found.push(path);
        }
    }
}

/// The documents that are checked, as `(name for messages, path)`.
fn documents() -> Vec<(String, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut paths = vec![root.join("README.md")];
    markdown_under(&root.join("docs"), &mut paths);
    markdown_under(&root.join("skills"), &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|path| {
            let relative = path.strip_prefix(root).expect("under the repository");
            let name: Vec<_> = relative
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect();
            (name.join("/"), path)
        })
        .collect()
}

/// The words of a shell command as the shell would pass them: lines joined
/// at a trailing backslash, double quotes grouping.
fn shell_words(command: &str) -> Vec<String> {
    let (mut words, mut word, mut quoted, mut started) = (Vec::new(), String::new(), false, false);
    for c in command.replace("\\\n", " ").chars() {
        match c {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

/// The `predict` command a document tells a reader to run, word for word,
/// or `None` when it shows none. A document may show it once.
fn shown_predict_command(name: &str, text: &str) -> Option<Vec<String>> {
    const START: &str = "uniscope predict --dry-run";
    let starts: Vec<usize> = text.match_indices(START).map(|(at, _)| at).collect();
    if starts.is_empty() {
        return None;
    }
    assert_eq!(
        starts.len(),
        1,
        "{name} should show the `{START}` command once"
    );
    let mut command = String::new();
    for line in text[starts[0]..].lines() {
        command.push_str(line);
        command.push('\n');
        if !line.ends_with('\\') {
            break;
        }
    }
    Some(shell_words(&command))
}

fn first_difference(expected: &str, actual: &str) -> String {
    let (mut expected, mut actual) = (expected.lines(), actual.lines());
    let mut number = 0;
    loop {
        number += 1;
        match (expected.next(), actual.next()) {
            (Some(e), Some(a)) if e == a => {}
            (None, None) => return "no difference".to_string(),
            (e, a) => {
                return format!(
                    "line {number}\n  the binary prints: {}\n  the document has:  {}",
                    e.unwrap_or("(nothing; the document is longer)"),
                    a.unwrap_or("(nothing; the document is shorter)")
                );
            }
        }
    }
}

const SAMPLE_OUTPUT: &str =
    "header\n\nWARN   a.one first\n  detail\n\nINFO   b.two\n\nWARN   a.three\n";

#[test]
fn an_excerpt_keeps_the_named_blocks_and_counts_the_rest() {
    assert_eq!(
        excerpt(SAMPLE_OUTPUT, &["WARN   a.one"]),
        "… (1 more block(s) of output not shown here) …\n\nWARN   a.one first\n  detail\n\n\
         … (2 more block(s) of output not shown here) …"
    );
    // Everything kept: nothing is reported as left out.
    assert_eq!(
        excerpt(
            "WARN   a.one\n\nWARN   a.three\n",
            &["WARN   a.one", "WARN   a.three"]
        ),
        "WARN   a.one\n\nWARN   a.three"
    );
}

#[test]
#[should_panic(expected = "the output has 2")]
fn an_excerpt_refuses_a_prefix_that_matches_two_blocks() {
    excerpt(SAMPLE_OUTPUT, &["WARN   a."]);
}

#[test]
#[should_panic(expected = "the output has 0")]
fn an_excerpt_refuses_a_prefix_that_matches_nothing() {
    excerpt(SAMPLE_OUTPUT, &["WARN   a.two"]);
}

/// The walk finds the README, the contributor docs, and the skill with its
/// reference pages. A directory dropped from the walk would otherwise go
/// unchecked without any test failing.
#[test]
fn the_documents_checked_include_the_readme_the_docs_and_the_skill() {
    let names: Vec<String> = documents().into_iter().map(|(name, _)| name).collect();
    for expected in [
        "README.md",
        "docs/ARCHITECTURE.md",
        "skills/uniscope/SKILL.md",
        "skills/uniscope/references/commands.md",
    ] {
        assert!(
            names.iter().any(|name| name == expected),
            "{expected} is not among the documents checked: {names:?}"
        );
    }
}

/// A document that passes, for the cases below to break one way each.
const SOUND: &str =
    "Text with `code`.\n\n```console\n$ uniscope check\nout\n```\n\n```sh\nuniscope collect\n```\n";

#[test]
fn a_sound_document_has_no_form_error() {
    assert_eq!(doc_form_error("doc.md", SOUND), None);
    // A dollar sign that is not a prompt, in prose and in a block.
    let dollars = format!(
        "{SOUND}Set `$HOME`, or pay $5.\n\n```sh\ncodesign \"$(command -v uniscope)\"\n```\n"
    );
    assert_eq!(doc_form_error("doc.md", &dollars), None);
}

#[test]
fn a_recording_written_any_other_way_is_refused() {
    let cases: [(&str, String, &str); 17] = [
        (
            "quoted fence",
            format!("{SOUND}> ```console\n> $ uniscope check\n> typed\n> ```\n"),
            "not three backticks at the left margin",
        ),
        (
            "fence in a list",
            format!("{SOUND}- item\n\n  ```text\n  typed\n  ```\n"),
            "not three backticks at the left margin",
        ),
        (
            "tilde fence",
            format!("{SOUND}~~~console\n$ uniscope check\ntyped\n~~~\n"),
            "not three backticks at the left margin",
        ),
        (
            "longer fence",
            format!("{SOUND}````console\n$ uniscope check\ntyped\n````\n"),
            "only by one lowercase word",
        ),
        (
            "spelled differently",
            format!("{SOUND}```Console\n$ uniscope check\ntyped\n```\n"),
            "only by one lowercase word",
        ),
        (
            "trailing space",
            format!("{SOUND}```console \n$ uniscope check\ntyped\n```\n"),
            "only by one lowercase word",
        ),
        (
            "prompt in another block",
            format!("{SOUND}```text\n$ uniscope check\ntyped\n```\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "html",
            format!("{SOUND}<pre>$ uniscope check\ntyped</pre>\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "table",
            format!("{SOUND}| `$ uniscope check` | typed |\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "quote",
            format!("{SOUND}> $ uniscope check\n> typed\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "any prompt in another block",
            format!("{SOUND}```sh\n$ brew install uniscope\n```\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "unclosed",
            format!("{SOUND}```sh\nuniscope collect\n"),
            "never closed",
        ),
        (
            "html, no arguments",
            format!("{SOUND}<pre>$ uniscope\ntyped</pre>\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "html, another spelling of the program",
            format!("{SOUND}<pre>$ ./uniscope --version\nuniscope 9.9.9</pre>\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "a tab after the prompt",
            format!("{SOUND}<pre>$\tuniscope check\ntyped</pre>\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "a prompt on its own line",
            format!("{SOUND}<pre>$\nuniscope check</pre>\n"),
            "a `$` prompt outside a generated block",
        ),
        (
            "text after a closing fence",
            format!("{SOUND}```sh\nuniscope collect\n```text\ntyped\n```\n"),
            "a closing fence must be three backticks and nothing else",
        ),
    ];
    for (name, readme, expected) in cases {
        let error = doc_form_error("doc.md", &readme).unwrap_or_default();
        assert!(error.contains(expected), "{name}: got {error:?}");
    }
}

#[test]
fn the_doc_transcripts_are_what_the_binary_prints() {
    let kept = std::env::var_os("UNISCOPE_DEMO_DIR").map(PathBuf::from);
    let root = kept
        .clone()
        .unwrap_or_else(|| common::unique_scratch("demo-log"));
    if kept.is_some() {
        assert!(
            !root.join("sites").exists(),
            "UNISCOPE_DEMO_DIR must be empty or absent: {} already holds a log",
            root.display()
        );
    }
    build_log(&root);

    // The command a reader is told to run is the command this test ran.
    let mut expected_command = vec![
        "uniscope".to_string(),
        "predict".to_string(),
        "--dry-run".to_string(),
    ];
    expected_command.extend(prediction_args());

    let update = std::env::var_os("UNISCOPE_UPDATE_DOCS").is_some();
    let (mut shown_predict, mut readme_blocks, mut stale) = (0, 0, Vec::new());
    for (name, path) in documents() {
        let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{name}: {e}"));
        if let Some(command) = shown_predict_command(&name, &text) {
            assert_eq!(
                command, expected_command,
                "the `predict` command in {name} is not the one this test runs"
            );
            shown_predict += 1;
        }
        let (fresh, blocks) = with_fresh_transcripts(&name, &text, &root);
        if name == "README.md" {
            readme_blocks = blocks;
        }
        if fresh == text {
            continue;
        }
        if update {
            fs::write(&path, &fresh).unwrap_or_else(|e| panic!("{name}: {e}"));
        } else {
            stale.push(format!(
                "{name}: first difference at {}",
                first_difference(&fresh, &text)
            ));
        }
    }
    assert!(readme_blocks > 0, "README.md has no transcript blocks");
    assert!(
        shown_predict > 0,
        "no document shows the `predict` command this test runs"
    );
    assert!(
        stale.is_empty(),
        "a document shows output the binary does not print.\n{}\n\
         If the change in output is intended, rewrite the transcripts with:\n  \
         UNISCOPE_UPDATE_DOCS=1 cargo test --test doc_transcripts",
        stale.join("\n")
    );

    if kept.is_none() {
        fs::remove_dir_all(&root).ok();
    }
}
