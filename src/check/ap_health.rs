//! AP health rules: physical-layer link state, self-relative CPU baseline,
//! observed uptime resets, and persistent VAP anomaly charts.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::fields::{PortLink, VapTelemetry, devices};

use super::{
    CheckReport, Confidence, Cotemporal, Evidence, Finding, Indeterminate, RULE_CPU_BASELINE,
    RULE_DEVICE_REBOOT, RULE_PORT_RENEGOTIATED, RULE_UPLINK_SPEED, RULE_VAP_ANOMALIES, Severity,
    SleClass, Subject, TimestampTies, exact_median, non_blank_subjects, resolve_cotemporal,
    subject_for,
};

/// Say which devices reported no `port_table` at all, instead of passing over
/// them. A device with an empty table has no ports; a device with no table has
/// not been asked, and a port rule that stays silent about it would read as
/// "checked and clean" (I15). One entry per rule, naming the devices, so a
/// site with several such devices gets one line and not one per device.
fn note_devices_without_port_table(
    rule: &'static str,
    responses: &Map<String, Value>,
    report: &mut CheckReport,
) {
    let unreported: Vec<String> = devices(responses)
        .unwrap_or_default()
        .into_iter()
        .filter(|dev| dev.ports.is_none())
        .map(|dev| match dev.name {
            Some(name) if !name.trim().is_empty() => format!("{name} ({})", dev.mac),
            _ => dev.mac,
        })
        .collect();
    if unreported.is_empty() {
        return;
    }
    report.indeterminate.push(Indeterminate {
        rule,
        subject: Some(Subject::Site {
            scope: "ports".to_string(),
        }),
        reason: format!(
            "{} device(s) reported no port_table in the newest snapshot, so their ports were \
             not assessed (not reported, which is different from having no ports): {}",
            unreported.len(),
            unreported.join(", ")
        ),
    });
}

/// Wired devices whose negotiated uplink speed sits below their own reported
/// `uplink.max_speed` (e.g. 100 Mbps on a 1000 Mbps link).
///
/// Self-comparing (`speed < max_speed`) rather than consulting a per-model
/// table: every wired device reports its own local interface/cage ceiling in
/// `uplink.max_speed`. Because `uplink.max_speed` is the LOCAL ceiling rather
/// than peer capability, confidence is capped at `Medium`.
///
/// Requires `uplink.up == Some(true)` and `speed > 0` (link-down Ethernet ports
/// report placeholder `0` or `10` Mbps). Wireless-uplink devices
/// (`uplink.type == "wireless"`) legitimately carry no wired speed and are
/// skipped without error.
pub(super) fn rule_uplink_speed_below_max(
    responses: &Map<String, Value>,
    report: &mut CheckReport,
) {
    let Some(devs) = devices(responses) else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_UPLINK_SPEED,
            subject: None,
            reason: "stat/device absent from this snapshot — see its reachability matrix"
                .to_string(),
        });
        return;
    };
    if devs.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_UPLINK_SPEED,
            subject: None,
            reason: "stat/device returned no identifiable device rows — uplink speed unknowable"
                .to_string(),
        });
        return;
    }

    let dev_meta: BTreeMap<String, (Option<String>, Option<String>)> = devs
        .iter()
        .map(|d| (d.mac.clone(), (d.name.clone(), d.model.clone())))
        .collect();
    let peers_map = crate::fields::port_peers(responses);

    let mut evaluated_wired = false;
    let mut all_wireless = true;
    let mut unknown_uplink = 0usize;

    for dev in devs {
        let subject = Subject::Device {
            mac: dev.mac.clone(),
            name: dev.name.clone(),
        };
        match dev.uplink_type.as_deref() {
            Some("wireless") => {
                // Mesh child with wireless backhaul: no wired uplink speed is expected.
            }
            Some("wire") => {
                all_wireless = false;
                if dev.uplink_up == Some(false) || dev.uplink_speed_mbps == Some(0) {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_UPLINK_SPEED,
                        subject: Some(subject),
                        reason: format!(
                            "wired uplink is down or reports 0 Mbps (uplink.up={:?}, \
                             uplink.speed={:?}); link speed cannot be judged while down",
                            dev.uplink_up, dev.uplink_speed_mbps
                        ),
                    });
                    continue;
                }
                if dev.uplink_up != Some(true) {
                    report.indeterminate.push(Indeterminate {
                        rule: RULE_UPLINK_SPEED,
                        subject: Some(subject),
                        reason: "wired uplink lacks `uplink.up == true` — link-up state is \
                                 unknowable, so link speed cannot be judged"
                            .to_string(),
                    });
                    continue;
                }
                match (dev.uplink_speed_mbps, dev.uplink_max_speed_mbps) {
                    (Some(speed), Some(max_speed)) if speed > 0 && max_speed > 0 => {
                        evaluated_wired = true;
                        if speed < max_speed {
                            let mut rest = vec![
                                Evidence::at(
                                    "uplink.max_speed",
                                    format!(
                                        "{max_speed} Mbps (local interface/cage ceiling, not \
                                         peer capability)"
                                    ),
                                    "stat_device",
                                ),
                                Evidence::at("uplink.type", "wire", "stat_device"),
                                Evidence::at("uplink.up", "true", "stat_device"),
                            ];
                            let peer_desc = if let Some(ref up_mac) = dev.uplink_mac {
                                let (p_name, p_model) = dev_meta
                                    .get(up_mac)
                                    .cloned()
                                    .unwrap_or_else(|| (dev.uplink_device_name.clone(), None));
                                let base =
                                    crate::fields::describe_port_peer(&crate::fields::PortPeer {
                                        kind: "device",
                                        mac: Some(up_mac.clone()),
                                        name: p_name,
                                        model: p_model,
                                        oui: None,
                                    });
                                match dev.uplink_remote_port {
                                    Some(p) => Some(format!("{base} port {p}")),
                                    None => Some(base),
                                }
                            } else {
                                dev.uplink_port_idx
                                    .and_then(|idx| peers_map.get(&(dev.mac.clone(), idx)))
                                    .map(|list| {
                                        list.iter()
                                            .filter(|p| p.kind == "device")
                                            .map(crate::fields::describe_port_peer)
                                            .collect::<Vec<_>>()
                                    })
                                    .filter(|devs| !devs.is_empty())
                                    .map(|devs| devs.join("; "))
                            };
                            if let Some(desc) = peer_desc {
                                rest.push(Evidence::at("uplink peer", desc, "stat_device"));
                            }
                            report.findings.push(Finding::new(
                                RULE_UPLINK_SPEED,
                                SleClass::ApHealth,
                                Severity::Warn,
                                // Medium: `uplink.max_speed` is the LOCAL interface/cage ceiling,
                                // not the link partner's advertised capability.
                                Confidence::Medium,
                                subject,
                                format!(
                                    "wired uplink negotiated {speed} Mbps while `uplink.up == \
                                     true`, below this device's local interface ceiling \
                                     `uplink.max_speed` ({max_speed} Mbps) at snapshot time. \
                                     `uplink.max_speed` reflects the local port or cage ceiling, \
                                     not peer capability. This is consistent with a damaged or \
                                     marginal cable or termination, a lower-speed link partner \
                                     (e.g., a 1G switch port, a 1G PoE injector on a 2.5G AP, a \
                                     1G SFP transceiver in a 10G SFP+ cage, or a 1G ISP ONT on a \
                                     gateway WAN port), a port profile speed cap, or a NIC/port \
                                     fault — and THIS MEASUREMENT CANNOT TELL THEM APART"
                                ),
                                Evidence::at(
                                    "uplink.speed",
                                    format!("{speed} Mbps"),
                                    "stat_device",
                                ),
                                rest,
                                format!(
                                    "verify the link partner's advertised capability, SFP \
                                     transceiver rating, or upstream switch port profile \
                                     (`speed_caps` / `media`) — if the peer itself caps at \
                                     {speed} Mbps, this is a link-partner ceiling rather than a \
                                     cable or negotiation fault"
                                ),
                            ));
                        }
                    }
                    (speed, max_speed) => {
                        report.indeterminate.push(Indeterminate {
                            rule: RULE_UPLINK_SPEED,
                            subject: Some(subject),
                            reason: format!(
                                "wired device lacks comparable uplink speed fields \
                                 (uplink.speed={speed:?}, uplink.max_speed={max_speed:?}) — \
                                 absent or non-positive, not clean"
                            ),
                        });
                    }
                }
            }
            _ => {
                all_wireless = false;
                unknown_uplink += 1;
            }
        }
    }

    if unknown_uplink > 0 {
        report.indeterminate.push(Indeterminate {
            rule: RULE_UPLINK_SPEED,
            subject: None,
            reason: format!(
                "{unknown_uplink} device(s) carried no recognized uplink.type (\"wire\" or \
                 \"wireless\") — uplink speed applicability unknowable"
            ),
        });
    }

    if evaluated_wired || all_wireless {
        report.rules_evaluated.insert(RULE_UPLINK_SPEED);
    }
}

/// Ports that were observed `up == true` at a higher speed and later observed
/// `up == true` at a lower speed across clocked `stat_device` snapshots.
///
/// Explicitly ignores `up != Some(true)` and `speed == 0` observations: down
/// ports report `speed: 10` on the gateway and `speed: 0` on an access point
/// (measured on the corpus), and `up: true, speed: 0` is an impossible register race rather than
/// a negotiated Ethernet speed.
///
/// Note on competing explanations: IEEE 802.3az EEE uses Low Power Idle at the
/// negotiated line rate and does NOT downshift link speed; Wake-on-LAN / ACPI
/// sleep states DO downshift peers to 10/100 Mbps.
struct UpPortObs {
    stamp_id: u32,
    speed: u64,
    port_name: Option<String>,
}

impl PartialEq for UpPortObs {
    fn eq(&self, other: &Self) -> bool {
        self.speed == other.speed
    }
}

#[derive(PartialEq)]
enum PortObs {
    Up(UpPortObs),
    Down,
    Incomplete,
}

#[derive(Default)]
pub(super) struct PortSpeedAcc {
    snapshots_with_ports: usize,
    missing_port_idx_rows: usize,
    port_obs_by_ts: BTreeMap<(String, u64), BTreeMap<u64, Cotemporal<PortObs>>>,
}

impl PortSpeedAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, devs: &[crate::fields::DeviceHealth]) {
        if devs
            .iter()
            .any(|d| d.ports.as_ref().is_some_and(|p| !p.is_empty()))
        {
            self.snapshots_with_ports += 1;
        }
        for dev in devs {
            for port in dev.ports.iter().flatten() {
                let Some(port_idx) = port.port_idx else {
                    if port.up != Some(false) {
                        self.missing_port_idx_rows += 1;
                    }
                    continue;
                };
                let obs = match port.up {
                    Some(false) => PortObs::Down,
                    Some(true) => match port.speed_mbps {
                        Some(speed) if speed > 0 => PortObs::Up(UpPortObs {
                            stamp_id,
                            speed,
                            port_name: port.name.clone(),
                        }),
                        _ => PortObs::Incomplete,
                    },
                    None => PortObs::Incomplete,
                };
                Cotemporal::push(
                    self.port_obs_by_ts
                        .entry((dev.mac.clone(), port_idx))
                        .or_default(),
                    ts_ms,
                    obs,
                );
            }
        }
    }

    pub(super) fn finish(
        self,
        stamps: &[String],
        responses: &Map<String, Value>,
        report: &mut CheckReport,
    ) {
        note_devices_without_port_table(RULE_PORT_RENEGOTIATED, responses, report);
        let PortSpeedAcc {
            snapshots_with_ports,
            missing_port_idx_rows,
            port_obs_by_ts,
        } = self;

        if snapshots_with_ports == 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_PORT_RENEGOTIATED,
                subject: Some(Subject::Site {
                    scope: "ports".to_string(),
                }),
                reason:
                    "no clocked snapshot in this log carries stat/device with port_table rows — \
                         port link-speed history is absent, not clean"
                        .to_string(),
            });
            return;
        }

        let mut evaluated_ports = Vec::new();
        let mut unassessable_ports = 0usize;
        let mut single_obs_ports = 0usize;
        let mut incomplete_ports = 0usize;
        let mut total_unorderable_conflicts = 0usize;

        for ((device_mac, port_idx), obs_by_ts) in port_obs_by_ts {
            let (resolved, port_conflicts) = resolve_cotemporal(obs_by_ts);
            total_unorderable_conflicts += port_conflicts;
            let mut up_obs = Vec::new();
            let mut has_incomplete = false;
            for (ts_ms, obs) in resolved {
                match obs {
                    PortObs::Up(sample) => up_obs.push((ts_ms, sample)),
                    PortObs::Incomplete => has_incomplete = true,
                    PortObs::Down => {}
                }
            }
            if up_obs.len() >= 2 {
                evaluated_ports.push((device_mac, port_idx, up_obs, port_conflicts));
            } else if up_obs.len() == 1 || has_incomplete || port_conflicts > 0 {
                unassessable_ports += 1;
                if up_obs.len() == 1 {
                    single_obs_ports += 1;
                } else {
                    incomplete_ports += 1;
                }
            }
        }

        if snapshots_with_ports < 2 || evaluated_ports.is_empty() {
            let conflict_note = if total_unorderable_conflicts > 0 {
                format!(
                    "; {total_unorderable_conflicts} co-temporal timestamp(s) dropped as unorderable \
                 due to conflicting port observations"
                )
            } else {
                String::new()
            };
            let reason = if snapshots_with_ports < 2 {
                format!(
                    "only {snapshots_with_ports} clocked snapshot carried stat/device port_table rows \
                 — link renegotiation requires at least 2 clocked observations"
                )
            } else {
                format!(
                    "{snapshots_with_ports} clocked snapshot(s) carried stat/device port_table rows, \
                 but zero ports had 2+ comparable `up == true` speed > 0 observations (ports were \
                 down, missing `up`/`speed`/`port_idx`, or reported 0 Mbps{conflict_note}) — link \
                 renegotiation is unassessable, not clean"
                )
            };
            report.indeterminate.push(Indeterminate {
                rule: RULE_PORT_RENEGOTIATED,
                subject: Some(Subject::Site {
                    scope: "ports".to_string(),
                }),
                reason,
            });
            return;
        }

        report.rules_evaluated.insert(RULE_PORT_RENEGOTIATED);
        let newest_peers = crate::fields::port_peers(responses);

        for (device_mac, port_idx, obs, port_conflicts) in evaluated_ports {
            // Track the latest consecutive downward speed step so a later drop
            // (e.g. 2500 -> 1000) is never shadowed by an earlier one (1000 -> 100),
            // and the transition bracket tightly spans the step itself.
            let mut latest_drop: Option<(u64, u64, u32, u64, u64, u32)> = None;
            for pair in obs.windows(2) {
                let (prev_ts, prev) = &pair[0];
                let (next_ts, next) = &pair[1];
                if next.speed < prev.speed {
                    latest_drop = Some((
                        prev.speed,
                        *prev_ts,
                        prev.stamp_id,
                        next.speed,
                        *next_ts,
                        next.stamp_id,
                    ));
                }
            }

            let Some((from_speed, from_ts, from_stamp_id, to_speed, to_ts, to_stamp_id)) =
                latest_drop
            else {
                continue;
            };
            let from_stamp = &stamps[from_stamp_id as usize];
            let to_stamp = &stamps[to_stamp_id as usize];
            let (latest_ts, latest) = obs.last().expect("obs has at least 2 observations");
            let port_label = obs
                .iter()
                .rev()
                .find_map(|(_, o)| o.port_name.as_deref())
                .map(|n| format!("port_table[{port_idx}] ({n})"))
                .unwrap_or_else(|| format!("port_table[{port_idx}]"));

            let mut evidence_rest = vec![
                Evidence::at(
                    "transition bracket",
                    format!(
                        "{} .. {}",
                        crate::quiet::fmt_utc_ms_exact(from_ts),
                        crate::quiet::fmt_utc_ms_exact(to_ts),
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    format!("latest observed port_table[{port_idx}].speed"),
                    format!(
                        "{} Mbps (up=true at {}; {})",
                        latest.speed,
                        crate::quiet::fmt_utc_ms_exact(*latest_ts),
                        stamps[latest.stamp_id as usize],
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "supplying snapshots",
                    format!("{from_stamp} -> {to_stamp}"),
                    "series",
                ),
                Evidence::at("up observations", obs.len().to_string(), "stat_device"),
            ];
            if let Some(peers) = newest_peers
                .get(&(device_mac.clone(), port_idx))
                .filter(|p| !p.is_empty())
            {
                let desc = peers
                    .iter()
                    .map(crate::fields::describe_port_peer)
                    .collect::<Vec<_>>()
                    .join("; ");
                evidence_rest.push(Evidence::at(
                    "connected peer (newest snapshot)",
                    desc,
                    "stat_device/stat_sta",
                ));
            }
            if port_conflicts > 0 {
                evidence_rest.push(Evidence::at(
                "co-temporal conflicts dropped",
                format!(
                    "{port_conflicts} timestamp(s) had conflicting co-temporal port observations \
                     and were dropped as unorderable"
                ),
                "series",
            ));
            }

            report.findings.push(Finding::new(
            RULE_PORT_RENEGOTIATED,
            SleClass::ApHealth,
            Severity::Info,
            Confidence::Medium,
            subject_for(&device_mac, responses),
            format!(
                "{port_label} dropped from {from_speed} Mbps to {to_speed} Mbps while `up == true` \
                 between {} and {} (latest observed: {} Mbps). This is consistent with a marginal \
                 cable or termination, a Wake-on-LAN / ACPI sleep link-speed downshift by the \
                 peer, or a different peer plugged into the port — and THIS MEASUREMENT CANNOT \
                 TELL THEM APART",
                crate::quiet::fmt_utc_ms_exact(from_ts),
                crate::quiet::fmt_utc_ms_exact(to_ts),
                latest.speed,
            ),
            Evidence::at(
                format!("port_table[{port_idx}].speed"),
                format!("{from_speed} -> {to_speed} Mbps (up=true)"),
                "stat_device",
            ),
            evidence_rest,
            format!(
                "test port_table[{port_idx}] with an active {from_speed} Mbps-capable peer \
                 (awake, not in Wake-on-LAN / ACPI sleep) or swap the patch cable and confirm \
                 subsequent snapshots report `up == true` holding at {from_speed} Mbps"
            ),
        ));
        }

        if unassessable_ports > 0 || missing_port_idx_rows > 0 {
            let missing_idx_note = if missing_port_idx_rows > 0 {
                format!("; {missing_port_idx_rows} port_table row(s) lacked port_idx")
            } else {
                String::new()
            };
            let conflict_note = if total_unorderable_conflicts > 0 {
                format!(
                    "; {total_unorderable_conflicts} co-temporal timestamp(s) dropped as unorderable \
                 due to conflicting values"
                )
            } else {
                String::new()
            };
            report.indeterminate.push(Indeterminate {
            rule: RULE_PORT_RENEGOTIATED,
            subject: Some(Subject::Site {
                scope: "ports".to_string(),
            }),
            reason: format!(
                "{unassessable_ports} observed port(s) had fewer than 2 comparable `up == true` \
                 speed > 0 observations ({single_obs_ports} with 1 observation; {incomplete_ports} \
                 with missing `up`/`speed`, 0 Mbps, or co-temporal conflicts{missing_idx_note}\
                 {conflict_note}) and could not be assessed for link renegotiation — absent or \
                 insufficient history, not clean"
            ),
        });
        } else if total_unorderable_conflicts > 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_PORT_RENEGOTIATED,
                subject: Some(Subject::Site {
                    scope: "ports".to_string(),
                }),
                reason: format!(
                    "{total_unorderable_conflicts} co-temporal timestamp(s) had conflicting port \
                 link-speed observations and were dropped as unorderable"
                ),
            });
        }
    }
}

/// Self-relative CPU elevation over `device.cpu_pct` via `SeriesAccumulator`.
///
/// Compares each device's recent 3-sample median against its own prior baseline
/// median (>= 9 samples), avoiding any per-model ceiling table: a switch idling
/// at 57% and an AP idling at 10% are each judged solely against themselves.
pub(super) fn rule_cpu_elevated_from_acc(
    responses: &Map<String, Value>,
    ruleset: &crate::ruleset::Ruleset,
    clocked_count: usize,
    index: &crate::series::SeriesAccumulator<'_>,
    report: &mut CheckReport,
) {
    const MIN_SAMPLES: usize = 12;
    const RECENT_LEN: usize = 3;

    let delta_threshold = ruleset.thresholds.cpu_baseline_delta_pct();
    if clocked_count < MIN_SAMPLES {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CPU_BASELINE,
            subject: None,
            reason: format!(
                "too few clocked stat/device snapshots for a self-relative CPU baseline: {} \
                 sample(s) available, need at least {MIN_SAMPLES} ({}+ baseline and {RECENT_LEN} \
                 recent) — insufficient history, not quiet",
                clocked_count,
                MIN_SAMPLES - RECENT_LEN
            ),
        });
        return;
    }

    let subjects = non_blank_subjects(index.subjects());
    if subjects.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_CPU_BASELINE,
            subject: None,
            reason: format!(
                "no clocked stat/device rows were observed across {} clocked snapshot(s) (0 of \
                 {MIN_SAMPLES} samples needed for a self-relative CPU baseline) — absent, not quiet",
                clocked_count
            ),
        });
        return;
    }

    let mut evaluated_any = false;
    for mac in subjects {
        let series = index.build(mac);
        let subject = subject_for(mac, responses);
        let usable: Vec<&crate::series::Point> = series
            .points
            .iter()
            .filter(|p| p.value.is_some() && p.in_progress == Some(false))
            .collect();
        if usable.len() < MIN_SAMPLES {
            report.indeterminate.push(Indeterminate {
                rule: RULE_CPU_BASELINE,
                subject: Some(subject),
                reason: format!(
                    "too few usable CPU samples: {} sample(s) observed, need at least \
                     {MIN_SAMPLES} ({}+ baseline and {RECENT_LEN} recent) to compare against this \
                     device's own baseline",
                    usable.len(),
                    MIN_SAMPLES - RECENT_LEN
                ),
            });
            continue;
        }

        evaluated_any = true;
        let split = usable.len() - RECENT_LEN;
        let baseline = &usable[..split];
        let recent = &usable[split..];
        let baseline_vals: Vec<f64> = baseline.iter().filter_map(|p| p.value).collect();
        let recent_vals: Vec<f64> = recent.iter().filter_map(|p| p.value).collect();
        let baseline_med = exact_median(&baseline_vals);
        let recent_med = exact_median(&recent_vals);
        let delta = recent_med - baseline_med;

        if delta < delta_threshold {
            continue;
        }

        let base_first = baseline.first().expect("baseline non-empty").at_ms;
        let base_last = baseline.last().expect("baseline non-empty").at_ms;
        let recent_first = recent.first().expect("recent non-empty").at_ms;
        let recent_last = recent.last().expect("recent non-empty").at_ms;

        report.findings.push(Finding::new(
            RULE_CPU_BASELINE,
            SleClass::ApHealth,
            Severity::Warn,
            Confidence::Medium,
            subject,
            format!(
                "recent CPU median {recent_med:.1}% ({RECENT_LEN} samples) sits +{delta:.1} \
                 percentage points above this device's own prior baseline median \
                 {baseline_med:.1}% ({} samples), at or above the {delta_threshold:.1} pp \
                 threshold in force (`thresholds.cpu_baseline_delta_pct`). This is consistent \
                 with a sustained traffic or IDS/IPS surge, a firmware regression, a stuck \
                 process or telemetry loop, or pending adoption/reprovisioning — and THIS \
                 MEASUREMENT CANNOT TELL THEM APART",
                baseline.len()
            ),
            Evidence::at(
                format!("recent median ({RECENT_LEN} samples)"),
                format!(
                    "{recent_med:.1}% ({} .. {})",
                    crate::quiet::fmt_utc_ms_exact(recent_first),
                    crate::quiet::fmt_utc_ms_exact(recent_last),
                ),
                "series",
            ),
            vec![
                Evidence::at(
                    format!("baseline median ({} samples)", baseline.len()),
                    format!(
                        "{baseline_med:.1}% ({} .. {})",
                        crate::quiet::fmt_utc_ms_exact(base_first),
                        crate::quiet::fmt_utc_ms_exact(base_last),
                    ),
                    "series",
                ),
                Evidence::at("delta", format!("+{delta:.1} percentage points"), "check"),
                Evidence::at(
                    "threshold in force (thresholds.cpu_baseline_delta_pct)",
                    format!("{delta_threshold:.1} percentage points (Assumed policy)"),
                    "config",
                ),
                Evidence::at(
                    "baseline caveat",
                    "self-relative median baseline only detects rises newer than half the prior \
                     corpus: a prolonged elevation lasting past half the baseline window pulls \
                     the baseline median up and masks itself (baseline contamination)"
                        .to_string(),
                    "reasoned",
                ),
            ],
            format!(
                "check `sys_stats.loadavg_15` alongside `series --metric device.cpu_pct \
                 --subject {mac}` across off-schedule or higher-cadence snapshots to rule out \
                 sampling aliasing with a periodic burst; if `loadavg_15` stays near baseline or \
                 non-aliased recent samples return within {delta_threshold:.1} percentage points \
                 of {baseline_med:.1}%, this was a transient or aliased spike rather than \
                 sustained CPU load"
            ),
        ));
    }

    if evaluated_any {
        report.rules_evaluated.insert(RULE_CPU_BASELINE);
    }
}

/// Minimum backward step in `stat/device.uptime` (seconds) treated as an
/// observed reboot rather than UniFi inform/extrapolation clock jitter
/// (Measured: 1-39s step-backs occur on live controllers without a reboot).
const REBOOT_UPTIME_JITTER_TOLERANCE_SECS: u64 = 120;

/// Device reboots inferred from decreasing `uptime` across consecutive clocked
/// `stat_device` snapshots.
///
/// Offline or placeholder rows (`state != 1` or `uptime == 0`) are ignored so
/// transient controller disconnects do not fire false high-confidence reboots,
/// and drops smaller than [`REBOOT_UPTIME_JITTER_TOLERANCE_SECS`] are absorbed
/// as inform/extrapolation jitter.
struct UptimeSample {
    stamp_id: u32,
    uptime_secs: u64,
}

impl PartialEq for UptimeSample {
    fn eq(&self, other: &Self) -> bool {
        self.uptime_secs == other.uptime_secs
    }
}

#[derive(PartialEq)]
enum DeviceUptimeObs {
    Online(UptimeSample),
    NotComparable,
}

#[derive(Default)]
pub(super) struct DeviceRebootAcc {
    clocked_dev_snaps: usize,
    device_obs_by_ts: BTreeMap<String, BTreeMap<u64, Cotemporal<DeviceUptimeObs>>>,
}

impl DeviceRebootAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, devs: &[crate::fields::DeviceHealth]) {
        self.clocked_dev_snaps += 1;
        for dev in devs {
            let obs = if dev.state == Some(1)
                && let Some(uptime) = dev.uptime_secs
                && uptime > 0
            {
                DeviceUptimeObs::Online(UptimeSample {
                    stamp_id,
                    uptime_secs: uptime,
                })
            } else {
                DeviceUptimeObs::NotComparable
            };
            Cotemporal::push(
                self.device_obs_by_ts.entry(dev.mac.clone()).or_default(),
                ts_ms,
                obs,
            );
        }
    }

    pub(super) fn finish(
        self,
        stamps: &[String],
        responses: &Map<String, Value>,
        report: &mut CheckReport,
    ) {
        if self.clocked_dev_snaps < 2 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_DEVICE_REBOOT,
                subject: None,
                reason: format!(
                    "fewer than 2 clocked stat/device snapshots ({} available) — uptime drop \
                     detection requires at least 2 clocked observations",
                    self.clocked_dev_snaps
                ),
            });
            return;
        }

        let device_obs_by_ts = self.device_obs_by_ts;

        let mut evaluated_devices = Vec::new();
        let mut unassessable_devices = 0usize;
        let mut zero_online_devices = 0usize;
        let mut single_online_devices = 0usize;
        let mut total_unorderable_conflicts = 0usize;

        for (mac, obs_by_ts) in device_obs_by_ts {
            let (resolved, dev_conflicts) = resolve_cotemporal(obs_by_ts);
            total_unorderable_conflicts += dev_conflicts;
            let online_obs: Vec<(u64, UptimeSample)> = resolved
                .into_iter()
                .filter_map(|(ts_ms, obs)| match obs {
                    DeviceUptimeObs::Online(sample) => Some((ts_ms, sample)),
                    DeviceUptimeObs::NotComparable => None,
                })
                .collect();
            if online_obs.len() >= 2 {
                evaluated_devices.push((mac, online_obs, dev_conflicts));
            } else {
                unassessable_devices += 1;
                if online_obs.is_empty() {
                    zero_online_devices += 1;
                } else {
                    single_online_devices += 1;
                }
            }
        }

        if evaluated_devices.is_empty() {
            let conflict_note = if total_unorderable_conflicts > 0 {
                format!(
                    " ({total_unorderable_conflicts} co-temporal timestamp(s) dropped as unorderable \
                 due to conflicting uptime observations)"
                )
            } else {
                String::new()
            };
            report.indeterminate.push(Indeterminate {
            rule: RULE_DEVICE_REBOOT,
            subject: None,
            reason: format!(
                "no device carried parseable online positive `uptime` across at least 2 clocked \
                 stat/device snapshots{conflict_note} — reboot detection cannot run"
            ),
        });
            return;
        }

        report.rules_evaluated.insert(RULE_DEVICE_REBOOT);

        for (mac, obs, dev_conflicts) in evaluated_devices {
            let mut reboots = Vec::new();
            for pair in obs.windows(2) {
                let (prev_ts, prev) = &pair[0];
                let (next_ts, next) = &pair[1];
                if prev.uptime_secs.saturating_sub(next.uptime_secs)
                    >= REBOOT_UPTIME_JITTER_TOLERANCE_SECS
                {
                    reboots.push((
                        *prev_ts,
                        prev.stamp_id,
                        prev.uptime_secs,
                        *next_ts,
                        next.stamp_id,
                        next.uptime_secs,
                    ));
                }
            }
            if reboots.is_empty() {
                continue;
            }

            let severity = if reboots.len() >= 2 {
                Severity::Warn
            } else {
                Severity::Info
            };
            let mut evidence_iter = reboots.iter().enumerate().map(
            |(idx, (prev_ts, prev_stamp_id, prev_u, next_ts, next_stamp_id, next_u))| {
                let prev_stamp = &stamps[*prev_stamp_id as usize];
                let next_stamp = &stamps[*next_stamp_id as usize];
                Evidence::at(
                    format!("reboot #{}", idx + 1),
                    format!(
                        "{} .. {} (uptime {prev_u}s -> {next_u}s; {prev_stamp} -> {next_stamp})",
                        crate::quiet::fmt_utc_ms_exact(*prev_ts),
                        crate::quiet::fmt_utc_ms_exact(*next_ts),
                    ),
                    "stat_device",
                )
            },
        );
            let evidence_first = evidence_iter
                .next()
                .expect("reboots is non-empty when emitting finding");
            let mut evidence_rest: Vec<Evidence> = evidence_iter.collect();
            evidence_rest.push(Evidence::at(
                "clocked observations",
                obs.len().to_string(),
                "stat_device",
            ));
            evidence_rest.push(Evidence::at(
                "uptime drop tolerance",
                format!(
                    ">= {REBOOT_UPTIME_JITTER_TOLERANCE_SECS}s (ignores offline `state != 1` / \
                 `uptime == 0` rows and 1-39s inform extrapolation jitter)"
                ),
                "check",
            ));
            if dev_conflicts > 0 {
                evidence_rest.push(Evidence::at(
                "co-temporal conflicts dropped",
                format!(
                    "{dev_conflicts} timestamp(s) had conflicting co-temporal uptime observations \
                     and were dropped as unorderable"
                ),
                "series",
            ));
            }

            report.findings.push(Finding::new(
                RULE_DEVICE_REBOOT,
                SleClass::ApHealth,
                severity,
                Confidence::High,
                subject_for(&mac, responses),
                format!(
                    "{} device uptime drop(s) observed across {} clocked stat/device observations. \
                 This is consistent with a firmware update, a manual or scheduled reboot, a power \
                 interruption or PoE brownout, or a watchdog/kernel crash — and THIS MEASUREMENT \
                 CANNOT TELL THEM APART",
                    reboots.len(),
                    obs.len()
                ),
                evidence_first,
                evidence_rest,
                "check snapshot-delta evidence (`diff` / `stat_device` firmware `version` change \
             across the bracket) and cross-check `events/all.jsonl` for `FIRMWARE_UPDATED_V2` or \
             an admin restart event inside the exact bracket(s) above; if an intentional firmware \
             update or admin restart is recorded there, the uptime drop is explained rather than \
             an unexpected reboot. Blind spot: if `snapshot_interval > prev_uptime`, a reboot \
             early in the gap can recover past `prev_uptime` before the next snapshot and go \
             unobserved here"
                    .to_string(),
            ));
        }

        if unassessable_devices > 0 {
            let conflict_note = if total_unorderable_conflicts > 0 {
                format!(
                    "; {total_unorderable_conflicts} co-temporal timestamp(s) dropped as unorderable \
                 due to conflicting values"
                )
            } else {
                String::new()
            };
            report.indeterminate.push(Indeterminate {
                rule: RULE_DEVICE_REBOOT,
                subject: Some(Subject::Site {
                    scope: "devices".to_string(),
                }),
                reason: format!(
                    "{unassessable_devices} observed device(s) had fewer than 2 comparable online \
                 (`state == 1`, `uptime > 0`) observations ({zero_online_devices} with 0 \
                 observations; {single_online_devices} with 1 observation{conflict_note}) and \
                 could not be assessed for reboots — absent or insufficient history, not clean"
                ),
            });
        } else if total_unorderable_conflicts > 0 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_DEVICE_REBOOT,
                subject: Some(Subject::Site {
                    scope: "devices".to_string(),
                }),
                reason: format!(
                    "{total_unorderable_conflicts} co-temporal timestamp(s) had conflicting device \
                 uptime observations and were dropped as unorderable"
                ),
            });
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum VapId {
    Bssid(String),
    RadioEssid {
        radio_or_band: String,
        essid: String,
    },
}

fn vap_id(vap: &VapTelemetry) -> Option<VapId> {
    if let Some(bssid) = &vap.bssid {
        return Some(VapId::Bssid(bssid.clone()));
    }
    let radio_or_band = vap.radio_name.clone().or_else(|| vap.band.clone())?;
    let essid = vap.essid.clone()?;
    Some(VapId::RadioEssid {
        radio_or_band,
        essid,
    })
}

/// One chart key across a VAP's observations. `valued` is the number of
/// observations in which the key had a number at all: a key the chart did
/// not carry, or carried as null, was not measured as zero.
#[derive(Default)]
struct VapKeyAcc {
    valued: usize,
    nonzero: usize,
    max: u64,
}

impl VapKeyAcc {
    fn observe(&mut self, count: u64) {
        self.valued += 1;
        if count > 0 {
            self.nonzero += 1;
        }
        self.max = self.max.max(count);
    }
}

struct VapAcc {
    latest_vap: VapTelemetry,
    reasons_obs: usize,
    anomalies_obs: usize,
    first_usable: Option<(u64, u32)>,
    last_usable: Option<(u64, u32)>,
    sentinel_exclusions: usize,
    /// Collection instants at which snapshots disagreed about this VAP.
    conflicting_instants: usize,
    num_sta_min: Option<u64>,
    num_sta_max: Option<u64>,
    reasons_keys: BTreeMap<String, VapKeyAcc>,
    anomalies_keys: BTreeMap<String, VapKeyAcc>,
}

/// Compact per-timestamp VAP observation with interned chart-key IDs.
/// Equality compares strictly what this rule reads (`num_sta` and the two
/// bar charts), ignoring `stamp_id` so the first sighting's stamp survives in
/// [`Cotemporal::One`].
struct CompactVap {
    stamp_id: u32,
    num_sta: Option<u64>,
    sentinel: bool,
    reasons: Option<Vec<(u16, u64)>>,
    anomalies: Option<Vec<(u16, u64)>>,
}

impl PartialEq for CompactVap {
    fn eq(&self, other: &Self) -> bool {
        self.num_sta == other.num_sta
            && self.reasons == other.reasons
            && self.anomalies == other.anomalies
    }
}

struct VapEntry {
    latest_ts_ms: u64,
    latest_vap: VapTelemetry,
    obs_by_ts: BTreeMap<u64, Cotemporal<CompactVap>>,
}

/// Order-independent streaming accumulator for `ap_health.vap_anomalies_persistent`.
///
/// Interns chart key names to `u16` and folds co-temporal sightings inline via
/// [`Cotemporal<CompactVap>`], matching every other longitudinal accumulator's
/// order-independence while staying ~1 MB across multi-month logs.
#[derive(Default)]
pub(super) struct VapAnomaliesAcc {
    instants: BTreeSet<u64>,
    key_to_id: std::collections::HashMap<String, u16>,
    keys: Vec<String>,
    observed: BTreeMap<(String, VapId), VapEntry>,
    unidentified_by_device: BTreeMap<String, (Option<String>, usize)>,
}

impl VapAnomaliesAcc {
    fn strip_charts(mut vap: VapTelemetry) -> VapTelemetry {
        vap.reasons_bar_chart = None;
        vap.anomalies_bar_chart = None;
        vap
    }

    fn intern_key(&mut self, key: &str) -> u16 {
        if let Some(&id) = self.key_to_id.get(key) {
            return id;
        }
        let id = u16::try_from(self.keys.len()).expect("VAP chart key count fits u16");
        self.keys.push(key.to_string());
        self.key_to_id.insert(key.to_string(), id);
        id
    }

    fn intern_chart(&mut self, chart: &Option<BTreeMap<String, u64>>) -> Option<Vec<(u16, u64)>> {
        chart.as_ref().map(|map| {
            let mut pairs: Vec<(u16, u64)> =
                map.iter().map(|(k, &v)| (self.intern_key(k), v)).collect();
            pairs.sort_unstable_by_key(|&(id, _)| id);
            pairs
        })
    }

    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, snap_vaps: Vec<VapTelemetry>) {
        if snap_vaps.is_empty() {
            return;
        }
        self.instants.insert(ts_ms);
        for vap in snap_vaps {
            let Some(vid) = vap_id(&vap) else {
                let entry = self
                    .unidentified_by_device
                    .entry(vap.device.mac.clone())
                    .or_insert_with(|| (vap.device.name.clone(), 0));
                if entry.0.is_none() {
                    entry.0 = vap.device.name.clone();
                }
                entry.1 += 1;
                continue;
            };
            let sentinel = vap.anomalies_is_empty_vap_sentinel();
            let reasons = self.intern_chart(&vap.reasons_bar_chart);
            let anomalies = self.intern_chart(&vap.anomalies_bar_chart);
            let num_sta = vap.num_sta;
            let mac = vap.device.mac.clone();
            let header = Self::strip_charts(vap);
            let entry = self.observed.entry((mac, vid)).or_insert_with(|| VapEntry {
                latest_ts_ms: ts_ms,
                latest_vap: header.clone(),
                obs_by_ts: BTreeMap::new(),
            });
            if ts_ms >= entry.latest_ts_ms {
                entry.latest_ts_ms = ts_ms;
                entry.latest_vap = header;
            }
            Cotemporal::push(
                &mut entry.obs_by_ts,
                ts_ms,
                CompactVap {
                    stamp_id,
                    num_sta,
                    sentinel,
                    reasons,
                    anomalies,
                },
            );
        }
    }

    pub(super) fn finish(self, stamps: &[String], report: &mut CheckReport) {
        const MIN_SAMPLES: usize = 6;
        if self.instants.len() < MIN_SAMPLES {
            report.indeterminate.push(Indeterminate {
                rule: RULE_VAP_ANOMALIES,
                subject: None,
                reason: format!(
                    "fewer than {MIN_SAMPLES} clocked stat/device snapshots with VAP telemetry \
                     ({} available, counting snapshots that share a collection instant once) — \
                     persistent VAP anomaly corroboration requires at least {MIN_SAMPLES} clocked \
                     observations; absent or insufficient history, not clean",
                    self.instants.len()
                ),
            });
            return;
        }
        let keys = &self.keys;
        let mut by_vap: BTreeMap<(String, VapId), VapAcc> = BTreeMap::new();
        for (key, entry) in self.observed {
            let (samples, conflicting_instants) = resolve_cotemporal(entry.obs_by_ts);
            let mut acc = VapAcc {
                latest_vap: entry.latest_vap,
                reasons_obs: 0,
                anomalies_obs: 0,
                first_usable: None,
                last_usable: None,
                sentinel_exclusions: 0,
                conflicting_instants,
                num_sta_min: None,
                num_sta_max: None,
                reasons_keys: BTreeMap::new(),
                anomalies_keys: BTreeMap::new(),
            };
            for (ts_ms, vap) in samples {
                if let Some(sta) = vap.num_sta {
                    acc.num_sta_min = Some(acc.num_sta_min.map_or(sta, |m| m.min(sta)));
                    acc.num_sta_max = Some(acc.num_sta_max.map_or(sta, |m| m.max(sta)));
                }
                if vap.sentinel {
                    acc.sentinel_exclusions += 1;
                }
                let reasons_chart = vap.reasons.as_deref().filter(|v| !v.is_empty());
                let anomalies_chart = if vap.sentinel {
                    None
                } else {
                    vap.anomalies.as_deref().filter(|v| !v.is_empty())
                };
                if reasons_chart.is_none() && anomalies_chart.is_none() {
                    continue;
                }
                if acc.first_usable.is_none() {
                    acc.first_usable = Some((ts_ms, vap.stamp_id));
                }
                acc.last_usable = Some((ts_ms, vap.stamp_id));
                if let Some(chart) = reasons_chart {
                    acc.reasons_obs += 1;
                    for &(kid, count) in chart {
                        acc.reasons_keys
                            .entry(keys[kid as usize].clone())
                            .or_default()
                            .observe(count);
                    }
                }
                if let Some(chart) = anomalies_chart {
                    acc.anomalies_obs += 1;
                    for &(kid, count) in chart {
                        acc.anomalies_keys
                            .entry(keys[kid as usize].clone())
                            .or_default()
                            .observe(count);
                    }
                }
            }
            by_vap.insert(key, acc);
        }
        let unidentified_by_device = self.unidentified_by_device;

        for (mac, (name, count)) in unidentified_by_device {
            report.indeterminate.push(Indeterminate {
            rule: RULE_VAP_ANOMALIES,
            subject: Some(Subject::Device { mac, name }),
            reason: format!(
                "{count} VAP row(s) lacked `bssid` and required (`radio_name`|`radio`, `essid`) \
                 identity — skipped to avoid merging distinct VAPs across bands or SSIDs"
            ),
        });
        }

        let mut evaluated_any = false;
        for ((mac, _vid), acc) in by_vap {
            let radio_name = acc.latest_vap.radio_name.clone();
            let essid = acc.latest_vap.essid.clone();
            let bssid = acc.latest_vap.bssid.clone();
            let subject = Subject::Radio {
                device_mac: mac,
                device_name: acc.latest_vap.device.name.clone(),
                radio: radio_name.clone(),
                band: acc.latest_vap.band.clone(),
            };
            let radio_label = radio_name.as_deref().unwrap_or("<unreported radio>");
            let essid_label = essid.as_deref().unwrap_or("<unreported essid>");
            let vap_desc = match bssid.as_deref() {
                Some(b) => format!("{radio_label} ({essid_label}, bssid={b})"),
                None => format!("{radio_label} ({essid_label})"),
            };

            let reasons_ready = acc.reasons_obs >= MIN_SAMPLES;
            let anomalies_ready = acc.anomalies_obs >= MIN_SAMPLES;
            let conflict_note = if acc.conflicting_instants > 0 {
                format!(
                    "; {} collection instant(s) left out because rows sharing the instant \
                 disagreed",
                    acc.conflicting_instants
                )
            } else {
                String::new()
            };

            if !reasons_ready && !anomalies_ready {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_VAP_ANOMALIES,
                    subject: Some(subject),
                    reason: format!(
                        "fewer than {MIN_SAMPLES} usable clocked VAP chart observations for \
                     {vap_desc} (reasons_obs={}, anomalies_obs={}, sentinel_excluded={}{}) — \
                     cannot assess persistence",
                        acc.reasons_obs, acc.anomalies_obs, acc.sentinel_exclusions, conflict_note
                    ),
                });
                continue;
            }

            evaluated_any = true;
            if acc.conflicting_instants > 0 {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_VAP_ANOMALIES,
                    subject: Some(subject.clone()),
                    reason: format!(
                        "{} collection instant(s) for {vap_desc} were left out because rows \
                     sharing the instant disagreed and nothing orders them — persistence was \
                     assessed over the rest",
                        acc.conflicting_instants
                    ),
                });
            }
            if !anomalies_ready {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_VAP_ANOMALIES,
                    subject: Some(subject.clone()),
                    reason: format!(
                        "anomalies_bar_chart under-sampled for {vap_desc} (anomalies_obs={}, \
                     sentinel_excluded={}; reasons_bar_chart evaluated with reasons_obs={}) — \
                     anomalies_bar_chart persistence not assessed",
                        acc.anomalies_obs, acc.sentinel_exclusions, acc.reasons_obs
                    ),
                });
            }
            if !reasons_ready {
                report.indeterminate.push(Indeterminate {
                    rule: RULE_VAP_ANOMALIES,
                    subject: Some(subject.clone()),
                    reason: format!(
                        "reasons_bar_chart under-sampled for {vap_desc} (reasons_obs={}; \
                     anomalies_bar_chart evaluated with anomalies_obs={}, sentinel_excluded={}) \
                     — reasons_bar_chart persistence not assessed",
                        acc.reasons_obs, acc.anomalies_obs, acc.sentinel_exclusions
                    ),
                });
            }

            // A key is assessed over the observations in which it had a value,
            // and only when there are enough of them. One valued too rarely is
            // reported as not assessed.
            struct PersistentKey<'k> {
                chart: &'static str,
                key: &'k str,
                nonzero: usize,
                valued: usize,
                max: u64,
                unvalued: usize,
            }
            let mut persistent: Vec<PersistentKey<'_>> = Vec::new();
            let mut too_few_values: Vec<String> = Vec::new();
            let mut never_assessed: Vec<String> = Vec::new();
            for (chart, ready, chart_obs, keys) in [
                (
                    "reasons_bar_chart",
                    reasons_ready,
                    acc.reasons_obs,
                    &acc.reasons_keys,
                ),
                (
                    "anomalies_bar_chart",
                    anomalies_ready,
                    acc.anomalies_obs,
                    &acc.anomalies_keys,
                ),
            ] {
                if !ready {
                    continue;
                }
                // A chart with enough observations in which no single counter
                // had enough values was not assessed at all, and that is said. A
                // zero-only counter that came and went beside assessed ones is
                // not: vendor charts add and drop keys, and a standing note per
                // VAP for a counter that was never non-zero would only be noise.
                if !keys.values().any(|k| k.valued >= MIN_SAMPLES) {
                    never_assessed.push(format!(
                        "no counter in {chart} had a value in {MIN_SAMPLES} of its {chart_obs} \
                     observations ({} counter(s) seen)",
                        keys.len()
                    ));
                }
                for (key, k) in keys {
                    if k.valued < MIN_SAMPLES {
                        if k.nonzero > 0 {
                            too_few_values
                                .push(format!("{chart}.{key} ({} of {chart_obs})", k.valued));
                        }
                        continue;
                    }
                    if k.nonzero * 5 >= k.valued * 4 {
                        persistent.push(PersistentKey {
                            chart,
                            key: key.as_str(),
                            nonzero: k.nonzero,
                            valued: k.valued,
                            max: k.max,
                            unvalued: chart_obs - k.valued,
                        });
                    }
                }
            }
            if !too_few_values.is_empty() || !never_assessed.is_empty() {
                let mut unassessed = too_few_values;
                unassessed.extend(never_assessed);
                report.indeterminate.push(Indeterminate {
                    rule: RULE_VAP_ANOMALIES,
                    subject: Some(subject.clone()),
                    reason: format!(
                        "counter(s) on {vap_desc} had a value in fewer than {MIN_SAMPLES} \
                     observations, so their persistence was not assessed: {} — an observation \
                     without a value for a counter is not a zero",
                        unassessed.join("; ")
                    ),
                });
            }
            if persistent.is_empty() {
                continue;
            }

            let (first_ts, first_stamp_id) = acc
                .first_usable
                .expect("at least one chart >= MIN_SAMPLES implies first_usable is present");
            let (last_ts, last_stamp_id) = acc
                .last_usable
                .expect("at least one chart >= MIN_SAMPLES implies last_usable is present");
            let first_stamp = &stamps[first_stamp_id as usize];
            let last_stamp = &stamps[last_stamp_id as usize];

            let persistent_list = persistent
                .iter()
                .map(|k| {
                    let unvalued = if k.unvalued > 0 {
                        format!("; no value in {} other observation(s)", k.unvalued)
                    } else {
                        String::new()
                    };
                    format!(
                        "{}.{} ({}/{}, max={}{unvalued})",
                        k.chart, k.key, k.nonzero, k.valued, k.max
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");

            let vap_ev = match bssid.as_deref() {
                Some(b) => format!("{radio_label} / essid={essid_label} / bssid={b}"),
                None => format!("{radio_label} / essid={essid_label}"),
            };

            let mut rest = vec![
                Evidence::at("vap", vap_ev, "stat_device"),
                Evidence::at(
                    "window span",
                    format!(
                        "{} .. {} (reasons_obs={}, anomalies_obs={}; {first_stamp} -> {last_stamp})",
                        crate::quiet::fmt_utc_ms_exact(first_ts),
                        crate::quiet::fmt_utc_ms_exact(last_ts),
                        acc.reasons_obs,
                        acc.anomalies_obs,
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "persistence threshold",
                    format!(
                        ">= 80% of the observations in which the counter had a value, and at least \
                     {MIN_SAMPLES} of them (exact integer check: nonzero * 5 >= valued * 4; \
                     reasons_obs={}, anomalies_obs={})",
                        acc.reasons_obs, acc.anomalies_obs
                    ),
                    "check",
                ),
                Evidence::at(
                    "vendor chart window",
                    format!(
                        "{:?}: vap_table.reasons_bar_chart and anomalies_bar_chart use undocumented \
                     Ubiquiti rolling windows and heuristic thresholds; strictly Info/Low \
                     corroboration, never a standalone verdict",
                        crate::types::Window::Unknown
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    "metric independence",
                    "corroborating evidence only — RF keys (`wifi_retries`/`high_wifi_retries`, \
                 `signal`/`weak_signal`, `phy_rate`/`low_phy_rate`) overlap and are NOT \
                 independent of `capacity.ap_retry_share`, `coverage.client_signal_sustained`, \
                 or `throughput.client_rate_concentrated_low`; L2/L3 keys (`no_dhcp_response`, \
                 `sta_arp_timeout`, `sta_dns_timeout`, `sta_dns_latency`, `tcp_packet_loss`, \
                 `high_disconnect_count`) do not overlap those direct RF rules but remain \
                 undocumented vendor heuristics"
                        .to_string(),
                    "check",
                ),
            ];
            if let (Some(min_sta), Some(max_sta)) = (acc.num_sta_min, acc.num_sta_max) {
                rest.push(Evidence::at(
                    "num_sta range",
                    format!("{min_sta}..={max_sta}"),
                    "stat_device",
                ));
            }
            if acc.conflicting_instants > 0 {
                rest.push(Evidence::at(
                    "collection instants left out",
                    format!(
                        "{} — rows sharing the instant disagreed about this VAP, and nothing \
                     orders them",
                        acc.conflicting_instants
                    ),
                    "stat_device",
                ));
            }
            if acc.sentinel_exclusions > 0 {
                rest.push(Evidence::at(
                "empty-VAP sentinel exclusions",
                format!(
                    "{} snapshot(s) had num_sta == 0 with >= 2 anomalies_bar_chart keys all == 1 \
                     and had anomalies_bar_chart ignored",
                    acc.sentinel_exclusions
                ),
                "stat_device",
            ));
            }

            report.findings.push(Finding::new(
            RULE_VAP_ANOMALIES,
            SleClass::ApHealth,
            Severity::Info,
            Confidence::Low,
            subject,
            format!(
                "persistent vendor VAP anomaly/reason counter(s) on {vap_desc} across usable \
                 clocked stat/device observations (reasons_obs={}, anomalies_obs={}; >= 80% \
                 non-zero per chart): {persistent_list}. Corroboration only (Window::Unknown; \
                 Info/Low): RF keys overlap `capacity.ap_retry_share`, \
                 `coverage.client_signal_sustained`, and \
                 `throughput.client_rate_concentrated_low`; L2/L3 keys do not overlap those RF \
                 rules but remain undocumented vendor heuristics",
                acc.reasons_obs, acc.anomalies_obs
            ),
            Evidence::at(
                "persistent VAP anomaly keys",
                persistent_list,
                "stat_device",
            ),
            rest,
            "cross-check each persistent key against the corresponding direct measurement series \
             (`capacity.ap_retry_share` for `reasons_bar_chart.wifi_retries` / \
             `anomalies_bar_chart.high_wifi_retries`, `coverage.client_signal_sustained` for \
             `reasons_bar_chart.signal` / `anomalies_bar_chart.weak_signal`, \
             `throughput.client_rate_concentrated_low` for `reasons_bar_chart.phy_rate` / \
             `anomalies_bar_chart.low_phy_rate`) or run client-side DHCP/ARP/DNS/TCP/disconnect \
             checks on this VAP for L2/L3 keys (`no_dhcp_response`, `sta_arp_timeout`, \
             `sta_dns_timeout`, `sta_dns_latency`, `tcp_packet_loss`, `high_disconnect_count`); \
             if the direct measurement series and client-side tests are clean, the vendor counter \
             reflects a benign heuristic artifact rather than real client impact"
                .to_string(),
        ));
        }

        if evaluated_any {
            report.rules_evaluated.insert(RULE_VAP_ANOMALIES);
        }
    }
}

// ---------------------------------------------------------------------------
// Physical layer: port error/flap/STP climbing, PoE budget/faults,
// mesh backhaul degradation & flap events, device temperature.
// ---------------------------------------------------------------------------

pub(super) const RULE_PORT_ERRORS_FLAPS: &str = "ap_health.port_errors_or_flaps_climbing";
pub(super) const RULE_POE_BUDGET: &str = "ap_health.poe_budget_high";
pub const RULE_MESH_BACKHAUL: &str = "ap_health.mesh_backhaul_degraded";
pub(super) const RULE_DEVICE_TEMP: &str = "ap_health.device_temperature_elevated";

fn extract_event_device_mac_local(record: &Value) -> String {
    let params = record.get("parameters");
    let raw = params
        .and_then(|p| p.get("DEVICE"))
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str)
        .or_else(|| {
            params
                .and_then(|p| p.get("AP"))
                .and_then(|a| a.get("id"))
                .and_then(Value::as_str)
        })
        .or_else(|| record.get("ap").and_then(Value::as_str))
        .unwrap_or("unknown")
        .trim();
    crate::types::Mac::parse(raw)
        .map(|m| m.as_str().to_string())
        .unwrap_or_else(|_| {
            if raw.is_empty() {
                "unknown".to_string()
            } else {
                raw.to_string()
            }
        })
}

/// Longitudinal Ethernet port error, link-flap, and STP state/churn detector
/// over clocked `stat/device` `port_table[]` rows.
///
/// Counter deltas are computed strictly across consecutive clocked observations
/// where device `uptime` did NOT decrease (a drop in `uptime` marks a reboot
/// counter reset and skips that interval rather than fabricating a delta).
#[derive(Clone)]
struct PortErrObs {
    stamp_id: u32,
    device_name: Option<String>,
    port_name: Option<String>,
    uptime_secs: Option<u64>,
    rx_errors: Option<u64>,
    tx_errors: Option<u64>,
    link_down_count: Option<u64>,
    stp_state: Option<String>,
    stp_state_changes: Option<u64>,
}

impl PartialEq for PortErrObs {
    fn eq(&self, other: &Self) -> bool {
        self.uptime_secs == other.uptime_secs
            && self.rx_errors == other.rx_errors
            && self.tx_errors == other.tx_errors
            && self.link_down_count == other.link_down_count
            && self.stp_state == other.stp_state
            && self.stp_state_changes == other.stp_state_changes
    }
}

#[derive(Default)]
pub(super) struct PortErrorsAcc {
    snapshots_with_ports: BTreeSet<u64>,
    by_port: BTreeMap<(String, u64), BTreeMap<u64, Cotemporal<PortErrObs>>>,
}

impl PortErrorsAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, devs: &[crate::fields::DeviceHealth]) {
        let mut saw_port = false;
        for dev in devs {
            for port in dev.ports.iter().flatten() {
                let Some(port_idx) = port.port_idx else {
                    continue;
                };
                saw_port = true;
                Cotemporal::push(
                    self.by_port.entry((dev.mac.clone(), port_idx)).or_default(),
                    ts_ms,
                    PortErrObs {
                        stamp_id,
                        device_name: dev.name.clone(),
                        port_name: port.name.clone(),
                        uptime_secs: dev.uptime_secs,
                        rx_errors: port.rx_errors,
                        tx_errors: port.tx_errors,
                        link_down_count: port.link_down_count,
                        stp_state: port.stp_state.clone(),
                        stp_state_changes: port.stp_state_changes,
                    },
                );
            }
        }
        if saw_port {
            self.snapshots_with_ports.insert(ts_ms);
        }
    }

    pub(super) fn finish(
        self,
        stamps: &[String],
        newest_responses: Option<&Map<String, Value>>,
        report: &mut CheckReport,
    ) {
        if let Some(responses) = newest_responses {
            note_devices_without_port_table(RULE_PORT_ERRORS_FLAPS, responses, report);
        }
        let PortErrorsAcc {
            snapshots_with_ports,
            by_port,
        } = self;

        if snapshots_with_ports.len() < 2 {
            report.indeterminate.push(Indeterminate {
                rule: RULE_PORT_ERRORS_FLAPS,
                subject: Some(Subject::Site {
                    scope: "ports".to_string(),
                }),
                reason: format!(
                    "fewer than 2 clocked snapshots carry stat/device port_table rows (observed {}) — \
                     cannot compute longitudinal port error, flap, or STP deltas",
                    snapshots_with_ports.len()
                ),
            });
            return;
        }

        let mut evaluated_any = false;
        let mut under_sampled_ports = 0usize;

        for ((device_mac, port_idx), obs_by_ts) in by_port {
            let (resolved, port_conflicts) = resolve_cotemporal(obs_by_ts);
            let has_any_telemetry = resolved.iter().any(|(_, obs)| {
                obs.rx_errors.is_some()
                    || obs.tx_errors.is_some()
                    || obs.link_down_count.is_some()
                    || obs.stp_state.is_some()
                    || obs.stp_state_changes.is_some()
            });
            if resolved.len() < 2 || !has_any_telemetry {
                under_sampled_ports += 1;
                continue;
            }
            evaluated_any = true;

            let mut err_intervals = 0usize;
            let mut total_rx_delta = 0u64;
            let mut total_tx_delta = 0u64;
            let mut total_flap_delta = 0u64;
            let mut total_stp_delta = 0u64;
            let mut had_rx_pair = false;
            let mut had_tx_pair = false;
            let mut had_flap_pair = false;
            let mut had_stp_pair = false;
            let mut reboot_skips = 0usize;

            for pair in resolved.windows(2) {
                let (_, prev) = &pair[0];
                let (_, cur) = &pair[1];
                if let (Some(prev_up), Some(cur_up)) = (prev.uptime_secs, cur.uptime_secs)
                    && cur_up < prev_up
                {
                    reboot_skips += 1;
                    continue;
                }
                if prev.rx_errors.is_some() && cur.rx_errors.is_some() {
                    had_rx_pair = true;
                }
                if prev.tx_errors.is_some() && cur.tx_errors.is_some() {
                    had_tx_pair = true;
                }
                if prev.link_down_count.is_some() && cur.link_down_count.is_some() {
                    had_flap_pair = true;
                }
                if prev.stp_state_changes.is_some() && cur.stp_state_changes.is_some() {
                    had_stp_pair = true;
                }
                let rx_d = match (prev.rx_errors, cur.rx_errors) {
                    (Some(p), Some(c)) if c > p => c - p,
                    _ => 0,
                };
                let tx_d = match (prev.tx_errors, cur.tx_errors) {
                    (Some(p), Some(c)) if c > p => c - p,
                    _ => 0,
                };
                if rx_d > 0 || tx_d > 0 {
                    err_intervals += 1;
                    total_rx_delta = total_rx_delta.saturating_add(rx_d);
                    total_tx_delta = total_tx_delta.saturating_add(tx_d);
                }
                if let (Some(p), Some(c)) = (prev.link_down_count, cur.link_down_count)
                    && c > p
                {
                    total_flap_delta = total_flap_delta.saturating_add(c - p);
                }
                if let (Some(p), Some(c)) = (prev.stp_state_changes, cur.stp_state_changes)
                    && c > p
                {
                    total_stp_delta = total_stp_delta.saturating_add(c - p);
                }
            }

            let total_err_delta = total_rx_delta.saturating_add(total_tx_delta);
            let (first_ts, first_obs) = resolved.first().expect("resolved has >= 2 observations");
            let (last_ts, last_obs) = resolved.last().expect("resolved has >= 2 observations");
            let stp_blocking = last_obs.stp_state.as_deref() == Some("blocking");

            let err_trigger = err_intervals >= 2 || total_err_delta >= 10;
            let flap_trigger = total_flap_delta >= 2;
            let stp_churn_trigger = total_stp_delta >= 2;
            let observed_instability = err_trigger
                || flap_trigger
                || stp_churn_trigger
                || (stp_blocking && total_stp_delta > 0);
            let standing_stp_blocking = stp_blocking && !observed_instability;

            if !observed_instability && !standing_stp_blocking {
                continue;
            }

            let fmt_delta = |had_pair: bool, delta: u64| {
                if had_pair {
                    format!("+{delta}")
                } else {
                    "absent".to_string()
                }
            };
            let rx_delta_str = fmt_delta(had_rx_pair, total_rx_delta);
            let tx_delta_str = fmt_delta(had_tx_pair, total_tx_delta);
            let flap_delta_str = fmt_delta(had_flap_pair, total_flap_delta);
            let stp_delta_str = fmt_delta(had_stp_pair, total_stp_delta);

            let device_name = resolved
                .iter()
                .rev()
                .find_map(|(_, o)| o.device_name.clone());
            let port_label = resolved
                .iter()
                .rev()
                .find_map(|(_, o)| o.port_name.as_deref())
                .map(|n| format!("port_table[{port_idx}] ({n})"))
                .unwrap_or_else(|| format!("port_table[{port_idx}]"));

            let mut triggers = Vec::new();
            if err_trigger {
                triggers.push(format!(
                    "errors climbing (rx_errors={rx_delta_str}, tx_errors={tx_delta_str} across \
                 {err_intervals} non-reboot interval(s))"
                ));
            }
            if flap_trigger {
                triggers.push(format!(
                    "link_down_count climbed by +{total_flap_delta} flap(s)"
                ));
            }
            if standing_stp_blocking {
                triggers.push(
                "standing STP blocked port (`stp_state == \"blocking\"`, no observed STP state \
                 churn)"
                    .to_string(),
            );
            } else if stp_blocking {
                triggers.push("latest stp_state is `blocking`".to_string());
            }
            if total_stp_delta >= 2 || (stp_blocking && total_stp_delta > 0) {
                triggers.push(format!(
                    "stp_state_changes climbed by +{total_stp_delta} transition(s)"
                ));
            }
            let trigger_summary = triggers.join("; ");

            let mut rest = vec![
                Evidence::at(
                    "window span",
                    format!(
                        "{} .. {} ({} observations; {} -> {})",
                        crate::quiet::fmt_utc_ms_exact(*first_ts),
                        crate::quiet::fmt_utc_ms_exact(*last_ts),
                        resolved.len(),
                        stamps[first_obs.stamp_id as usize],
                        stamps[last_obs.stamp_id as usize],
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    format!("port_table[{port_idx}] error deltas"),
                    format!(
                        "rx_errors={rx_delta_str}, tx_errors={tx_delta_str} \
                     (positive intervals={err_intervals})"
                    ),
                    "stat_device",
                ),
                Evidence::at(
                    format!("port_table[{port_idx}] flap/STP deltas"),
                    format!(
                        "link_down_count={flap_delta_str}, stp_state_changes={stp_delta_str}, \
                     latest stp_state={}",
                        last_obs.stp_state.as_deref().unwrap_or("<absent>")
                    ),
                    "stat_device",
                ),
            ];
            if reboot_skips > 0 {
                rest.push(Evidence::at(
                "reboot intervals skipped",
                format!(
                    "{reboot_skips} interval(s) skipped because device uptime decreased (counter \
                     reset)"
                ),
                "stat_device",
            ));
            }
            if port_conflicts > 0 {
                rest.push(Evidence::at(
                "co-temporal conflicts dropped",
                format!(
                    "{port_conflicts} timestamp(s) had conflicting co-temporal port observations \
                     and were dropped as unorderable"
                ),
                "series",
            ));
            }

            let (severity, summary, primary_key) = if standing_stp_blocking {
                (
                    Severity::Info,
                    format!(
                        "{port_label}: standing STP blocked port — normal redundant-path topology; \
                     verify intentional ({trigger_summary}). No climbing port errors, link flaps, \
                     or STP state-change deltas were observed across this window"
                    ),
                    format!("port_table[{port_idx}] standing STP state"),
                )
            } else {
                (
                    Severity::Warn,
                    format!(
                        "{port_label} exhibited physical-layer or L2 instability: {trigger_summary}. \
                     Consistent with a damaged cable or termination, failing SFP/transceiver, peer \
                     power-cycling/reboots, or an L2 spanning-tree loop — and this counter view \
                     cannot separate a bad cable from an intentional redundant-link topology or \
                     planned peer maintenance"
                    ),
                    format!("port_table[{port_idx}] instability"),
                )
            };

            report.findings.push(Finding::new(
                RULE_PORT_ERRORS_FLAPS,
                SleClass::ApHealth,
                severity,
                Confidence::High,
                Subject::Device {
                    mac: device_mac,
                    name: device_name,
                },
                summary,
                Evidence::at(primary_key, trigger_summary, "stat_device"),
                rest,
                format!(
                    "inspect the physical cable, patch panel, and SFP module on {port_label} and \
                 confirm whether the peer device was intentionally rebooted or whether STP \
                 `blocking` is an expected redundant-link standby path; if counters stabilize at \
                 zero delta after reseating or replacing the link, the fault was physical"
                ),
            ));
        }

        if !evaluated_any {
            report.indeterminate.push(Indeterminate {
                rule: RULE_PORT_ERRORS_FLAPS,
                subject: Some(Subject::Site {
                    scope: "ports".to_string(),
                }),
                reason: "no port in stat/device had >= 2 resolved clocked observations — cannot \
                     evaluate port error, flap, or STP deltas"
                    .to_string(),
            });
            return;
        }

        report.rules_evaluated.insert(RULE_PORT_ERRORS_FLAPS);
        if under_sampled_ports > 0 {
            report.indeterminate.push(Indeterminate {
            rule: RULE_PORT_ERRORS_FLAPS,
            subject: Some(Subject::Site {
                scope: "ports".to_string(),
            }),
            reason: format!(
                "{under_sampled_ports} sibling port(s) in stat/device had fewer than 2 resolved \
                 clocked observations and were not evaluated"
            ),
        });
        }
    }
}

/// PoE budget pressure and active PoE port fault detector over the newest
/// `stat/device` snapshot.
///
/// Only flags `poe_good == Some(false)` when `poe_enable == Some(true)` —
/// disabled PoE ports routinely report `poe_good: false` and are NOT faults.
pub(super) fn rule_poe_budget_high(responses: &Map<String, Value>, report: &mut CheckReport) {
    note_devices_without_port_table(RULE_POE_BUDGET, responses, report);
    let Some(devs) = devices(responses) else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_POE_BUDGET,
            subject: None,
            reason: "stat/device absent from this snapshot — PoE budget and port status unknowable"
                .to_string(),
        });
        return;
    };
    if devs.is_empty() {
        report.indeterminate.push(Indeterminate {
            rule: RULE_POE_BUDGET,
            subject: None,
            reason: "stat/device returned no identifiable device rows — PoE status unknowable"
                .to_string(),
        });
        return;
    }

    let mut evaluated_any = false;
    for dev in devs {
        let budget = match (dev.total_used_power_watts, dev.total_max_power_watts) {
            (Some(used), Some(max)) if used.is_finite() && max.is_finite() && max > 0.0 => {
                Some((used, max, used / max))
            }
            _ => None,
        };
        let active_poe_ports: Vec<&PortLink> = dev
            .ports
            .iter()
            .flatten()
            .filter(|p| p.poe_enable == Some(true) && p.poe_good.is_some())
            .collect();
        if budget.is_none() && active_poe_ports.is_empty() {
            continue;
        }
        evaluated_any = true;

        let faulted_ports: Vec<&PortLink> = active_poe_ports
            .iter()
            .copied()
            .filter(|p| p.poe_good == Some(false))
            .collect();

        let warn_budget = budget.is_some_and(|(_, _, ratio)| ratio >= 0.85);
        let info_budget = budget.is_some_and(|(_, _, ratio)| (0.75..0.85).contains(&ratio));
        let has_fault = !faulted_ports.is_empty();

        if !has_fault && !warn_budget && !info_budget {
            continue;
        }

        let severity = if has_fault || warn_budget {
            Severity::Warn
        } else {
            Severity::Info
        };

        let mut parts = Vec::new();
        let mut rest = Vec::new();
        if let Some((used, max, ratio)) = budget {
            let pct = ratio * 100.0;
            parts.push(format!(
                "PoE draw {used:.1}W / {max:.1}W ({pct:.1}% of device budget)"
            ));
            rest.push(Evidence::at(
                "total_used_power / total_max_power",
                format!("{used:.1}W / {max:.1}W ({pct:.1}%)"),
                "stat_device",
            ));
        }
        if has_fault {
            let fault_list: Vec<String> = faulted_ports
                .iter()
                .map(|p| {
                    let idx = p
                        .port_idx
                        .map(|i| format!("port_table[{i}]"))
                        .unwrap_or_else(|| "port_table[?]".to_string());
                    let label = match p.name.as_deref() {
                        Some(n) => format!("{idx} ({n})"),
                        None => idx,
                    };
                    match p.poe_power_watts {
                        Some(w) if w.is_finite() => format!("{label}: poe_good=false ({w:.1}W)"),
                        _ => format!("{label}: poe_good=false"),
                    }
                })
                .collect();
            let joined = fault_list.join(", ");
            parts.push(format!("active PoE port fault(s): {joined}"));
            rest.push(Evidence::at("active PoE faults", joined, "stat_device"));
        }
        rest.push(Evidence::at(
            "poe thresholds",
            "Warn >= 85% budget or active port (poe_enable=true && poe_good=false); Info 75%..85%",
            "check",
        ));

        let primary_val = parts.join("; ");
        report.findings.push(Finding::new(
            RULE_POE_BUDGET,
            SleClass::ApHealth,
            severity,
            Confidence::High,
            Subject::Device {
                mac: dev.mac.clone(),
                name: dev.name.clone(),
            },
            format!(
                "PoE power headroom or active port delivery issue: {primary_val}. High budget \
                 utilization leaves little headroom for AP boot spikes, IR illuminators, or cold \
                 starts; `poe_good == false` on a `poe_enable == true` port indicates the switch \
                 is not delivering clean PoE (overload, short, non-PoE peer, or cable fault)"
            ),
            Evidence::at("poe status", primary_val, "stat_device"),
            rest,
            "verify per-port PoE draw and powered-device class requirements on the switch — if \
             the faulted port has no PoE-capable device attached (or PoE is unused on that port), \
             disable PoE on the port; if budget draw stays safely below peak class allocation \
             under full AP/camera load, headroom may still be sufficient"
                .to_string(),
        ));
    }

    if evaluated_any {
        report.rules_evaluated.insert(RULE_POE_BUDGET);
    } else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_POE_BUDGET,
            subject: None,
            reason: "no device in stat/device reports PoE budget (total_max_power > 0 with \
                     total_used_power) or active PoE ports (poe_enable == true with poe_good)"
                .to_string(),
        });
    }
}

/// Wireless mesh backhaul degradation: wired -> wireless fallback across clocked
/// snapshots, multi-hop mesh (`uplink_depth >= 2`), or low wireless uplink SNR
/// (`uplink.rssi < thresholds.mesh_min_snr_db`, typed in positive dB SNR).
#[derive(Clone, Copy, PartialEq, Eq)]
enum WireLiveness {
    Down,
    Eligible,
}

#[derive(Clone)]
struct MeshObs {
    stamp_id: u32,
    device_name: Option<String>,
    uplink_type: Option<String>,
    /// Evaluated only when `uplink_type == Some("wire")` so co-temporal
    /// observations conflict only over what this rule discriminates on (e.g.
    /// `100 Mbps` vs `1000 Mbps` with no down indicator both map to `Eligible`).
    wire_liveness: Option<WireLiveness>,
    uplink_depth: Option<u64>,
    uplink_rssi_db: Option<f64>,
    uplink_ap_mac: Option<String>,
}

impl PartialEq for MeshObs {
    fn eq(&self, other: &Self) -> bool {
        self.uplink_type == other.uplink_type
            && self.wire_liveness == other.wire_liveness
            && self.uplink_depth == other.uplink_depth
            && self.uplink_rssi_db.map(f64::to_bits) == other.uplink_rssi_db.map(f64::to_bits)
            && self.uplink_ap_mac == other.uplink_ap_mac
    }
}

fn classify_mesh_wire(
    ut: Option<&str>,
    up: Option<bool>,
    speed: Option<u64>,
    port_idx_raw: Option<i64>,
) -> Option<WireLiveness> {
    if ut != Some("wire") {
        None
    } else if up == Some(false) || speed == Some(0) || port_idx_raw.is_some_and(|idx| idx <= 0) {
        Some(WireLiveness::Down)
    } else {
        Some(WireLiveness::Eligible)
    }
}

#[derive(Default)]
pub(super) struct MeshBackhaulAcc {
    any_stat_device: bool,
    any_uplink_type: bool,
    by_dev_clocked: BTreeMap<String, BTreeMap<u64, Cotemporal<MeshObs>>>,
}

impl MeshBackhaulAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, devs: &[crate::fields::DeviceHealth]) {
        self.any_stat_device = true;
        for dev in devs {
            if dev.uplink_type.is_some() {
                self.any_uplink_type = true;
            }
            let wire_liveness = classify_mesh_wire(
                dev.uplink_type.as_deref(),
                dev.uplink_up,
                dev.uplink_speed_mbps,
                dev.uplink_port_idx_raw,
            );
            Cotemporal::push(
                self.by_dev_clocked.entry(dev.mac.clone()).or_default(),
                ts_ms,
                MeshObs {
                    stamp_id,
                    device_name: dev.name.clone(),
                    uplink_type: dev.uplink_type.clone(),
                    wire_liveness,
                    uplink_depth: dev.uplink_depth,
                    uplink_rssi_db: dev.uplink_rssi_db.map(|d| d.value()),
                    uplink_ap_mac: dev.uplink_ap_mac.clone(),
                },
            );
        }
    }

    pub(super) fn finish(
        mut self,
        stamps: &[String],
        newest: Option<(u32, &Map<String, Value>)>,
        ruleset: &crate::ruleset::Ruleset,
        report: &mut CheckReport,
    ) {
        let min_snr_db = ruleset.thresholds.mesh_min_snr_db();
        let mut newest_by_dev: BTreeMap<String, MeshObs> = BTreeMap::new();
        if let Some((newest_stamp_id, newest_responses)) = newest
            && let Some(devs) = devices(newest_responses)
        {
            self.any_stat_device = true;
            for dev in devs {
                if dev.uplink_type.is_some() {
                    self.any_uplink_type = true;
                }
                let wire_liveness = classify_mesh_wire(
                    dev.uplink_type.as_deref(),
                    dev.uplink_up,
                    dev.uplink_speed_mbps,
                    dev.uplink_port_idx_raw,
                );
                newest_by_dev.insert(
                    dev.mac.clone(),
                    MeshObs {
                        stamp_id: newest_stamp_id,
                        device_name: dev.name,
                        uplink_type: dev.uplink_type,
                        wire_liveness,
                        uplink_depth: dev.uplink_depth,
                        uplink_rssi_db: dev.uplink_rssi_db.map(|d| d.value()),
                        uplink_ap_mac: dev.uplink_ap_mac,
                    },
                );
            }
        }
        let any_stat_device = self.any_stat_device;
        let any_uplink_type = self.any_uplink_type;
        let mut by_dev_clocked = self.by_dev_clocked;

        if !any_stat_device {
            report.indeterminate.push(Indeterminate {
                rule: RULE_MESH_BACKHAUL,
                subject: None,
                reason: "stat/device absent from this log — mesh backhaul state unknowable"
                    .to_string(),
            });
            return;
        }
        if !any_uplink_type {
            report.indeterminate.push(Indeterminate {
                rule: RULE_MESH_BACKHAUL,
                subject: None,
                reason:
                    "no device in stat/device reports uplink.type — mesh backhaul state unknowable"
                        .to_string(),
            });
            return;
        }

        report.rules_evaluated.insert(RULE_MESH_BACKHAUL);

        let all_macs: BTreeSet<String> = by_dev_clocked
            .keys()
            .chain(newest_by_dev.keys())
            .cloned()
            .collect();

        for mac in all_macs {
            let mut fallback: Option<(u64, u32, u64, u32)> = None;
            let mut conflicts = 0usize;
            let mut latest_obs: Option<MeshObs> = newest_by_dev.get(&mac).cloned();

            if let Some(obs_by_ts) = by_dev_clocked.remove(&mac) {
                let (resolved, c) = resolve_cotemporal(obs_by_ts);
                conflicts = c;
                for (idx, pair) in resolved.windows(2).enumerate() {
                    let (prev_ts, prev) = &pair[0];
                    let (cur_ts, cur) = &pair[1];
                    if prev.uplink_type.as_deref() == Some("wire")
                        && cur.uplink_type.as_deref() == Some("wireless")
                    {
                        // Guard against wireless mesh disconnect placeholders (Measured
                        // on AC Mesh / Network 11.x): when a wireless-meshed AP briefly
                        // loses its parent (`uplink_bssid == 00:00:00:00:00:00`), the
                        // controller can emit a single `"wire"` snapshot with `up=false`,
                        // `speed=0`, or no link speed before returning to `"wireless"`.
                        // Reject explicitly down/zero-speed wires and isolated 1-sample
                        // `wireless -> wire -> wireless` blips lacking positive speed.
                        // Require an established eligible wired baseline before
                        // calling a `wire -> wireless` fallback: `prev` must have
                        // no reported down indicator (`up != false`, `speed != 0`,
                        // `port_idx >= 1` when reported) AND must either start this
                        // device's resolved series (`idx == 0`) or immediately
                        // follow another eligible wired observation (`>= 2`
                        // consecutive eligible samples).
                        let established_wire = prev.wire_liveness == Some(WireLiveness::Eligible)
                            && (idx == 0
                                || resolved[idx - 1].1.wire_liveness
                                    == Some(WireLiveness::Eligible));
                        if established_wire {
                            fallback = Some((*prev_ts, prev.stamp_id, *cur_ts, cur.stamp_id));
                        }
                    }
                }
                if latest_obs.is_none() {
                    latest_obs = resolved.into_iter().last().map(|(_, o)| o);
                }
            }

            let Some(latest) = latest_obs else {
                continue;
            };
            let is_wireless = latest.uplink_type.as_deref() == Some("wireless");
            let deep_hop = is_wireless && latest.uplink_depth.is_some_and(|d| d >= 2);
            let low_snr = is_wireless
                && latest
                    .uplink_rssi_db
                    .is_some_and(|snr| snr.is_finite() && snr < min_snr_db);

            if fallback.is_none() && !deep_hop && !low_snr {
                continue;
            }

            let confidence = if fallback.is_some() || deep_hop {
                Confidence::High
            } else {
                Confidence::Medium
            };

            let mut reasons = Vec::new();
            let mut rest = Vec::new();
            if let Some((from_ts, from_stamp_id, to_ts, to_stamp_id)) = fallback {
                let from_stamp = &stamps[from_stamp_id as usize];
                let to_stamp = &stamps[to_stamp_id as usize];
                reasons.push(format!(
                    "uplink fell back from `wire` to `wireless` between {} and {}",
                    crate::quiet::fmt_utc_ms_exact(from_ts),
                    crate::quiet::fmt_utc_ms_exact(to_ts)
                ));
                rest.push(Evidence::at(
                    "uplink fallback bracket",
                    format!(
                        "{} .. {} ({from_stamp} -> {to_stamp})",
                        crate::quiet::fmt_utc_ms_exact(from_ts),
                        crate::quiet::fmt_utc_ms_exact(to_ts)
                    ),
                    "stat_device",
                ));
            }
            if deep_hop {
                let depth = latest.uplink_depth.unwrap_or(0);
                reasons.push(format!(
                    "multi-hop wireless mesh (`uplink_depth={depth} >= 2`)"
                ));
                rest.push(Evidence::at(
                    "uplink_depth",
                    format!("{depth} hops"),
                    "stat_device",
                ));
            }
            if low_snr {
                let snr = latest.uplink_rssi_db.unwrap_or(0.0);
                reasons.push(format!(
                    "wireless backhaul SNR {snr:.1} dB below threshold {min_snr_db:.1} dB \
                 (`uplink.rssi` is positive dB SNR, not dBm)"
                ));
                rest.push(Evidence::at(
                    "uplink.rssi (SNR)",
                    format!(
                        "{snr:.1} dB (threshold thresholds.mesh_min_snr_db = {min_snr_db:.1} dB)"
                    ),
                    "stat_device",
                ));
            }
            if let Some(parent) = latest.uplink_ap_mac.as_deref() {
                rest.push(Evidence::at("uplink_ap_mac", parent, "stat_device"));
            }
            if let Some(ut) = latest.uplink_type.as_deref() {
                rest.push(Evidence::at("latest uplink.type", ut, "stat_device"));
            }
            if conflicts > 0 {
                rest.push(Evidence::at(
                "co-temporal conflicts dropped",
                format!(
                    "{conflicts} timestamp(s) had conflicting co-temporal uplink observations and \
                     were dropped as unorderable"
                ),
                "series",
            ));
            }

            let summary_causes = reasons.join("; ");
            report.findings.push(Finding::new(
                RULE_MESH_BACKHAUL,
                SleClass::ApHealth,
                Severity::Warn,
                confidence,
                Subject::Device {
                    mac,
                    name: latest.device_name,
                },
                format!(
                    "mesh backhaul degraded: {summary_causes}. A wired AP falling back to wireless \
                 mesh usually indicates a failed Ethernet link or switch port; multi-hop or \
                 low-SNR wireless backhaul halves throughput per hop and amplifies co-channel \
                 contention"
                ),
                Evidence::at("mesh backhaul condition", summary_causes, "stat_device"),
                rest,
                "check the AP's wired Ethernet link, cable, and upstream PoE switch port if wired \
             operation was expected; for intentional wireless mesh, verify parent AP placement, \
             line-of-sight, and whether an instantaneous SNR dip recovers under steady traffic"
                    .to_string(),
            ));
        }
    }
}

/// Event-stream half of `ap_health.mesh_backhaul_degraded`: counts actual
/// `DEVICE_STOP_MESH <-> DEVICE_MESHED` direction alternations per device
/// within a 24-hour sliding window in `events/all.jsonl` (`>= 3` direction
/// flips = `>= 4` alternating transitions). Duplicate identical rows without
/// direction changes do not fire.
pub fn mesh_flap_events(
    report: &mut CheckReport,
    events: Option<&crate::events::FilteredEventStream>,
    names: &BTreeMap<String, String>,
) {
    const TWENTY_FOUR_HOURS_MS: u64 = 24 * 3_600_000;
    // 3 direction flips = 4 alternating state transitions (e.g. MESHED -> STOP -> MESHED -> STOP).
    const MIN_FLIPS_24H: usize = 3;

    let Some(stream) = events else {
        report.indeterminate.push(Indeterminate {
            rule: RULE_MESH_BACKHAUL,
            subject: Some(Subject::Site {
                scope: "events".to_string(),
            }),
            reason: "events/all.jsonl is absent or unreadable — mesh flap event history \
                     unknowable (absent, not clean)"
                .to_string(),
        });
        return;
    };

    report.rules_evaluated.insert(RULE_MESH_BACKHAUL);

    struct MeshHit {
        ts_ms: u64,
        id: String,
        key: String,
        is_meshed: bool,
        parent: Option<String>,
    }

    let mut grouped: BTreeMap<String, Vec<MeshHit>> = BTreeMap::new();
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
        let is_meshed = if upper.starts_with("DEVICE_MESHED") {
            true
        } else if upper.starts_with("DEVICE_STOP_MESH") {
            false
        } else {
            continue;
        };
        let mac = extract_event_device_mac_local(record);
        let parent = record
            .get("parameters")
            .and_then(|p| p.get("MESH_PARENT"))
            .and_then(|mp| {
                mp.get("name")
                    .and_then(Value::as_str)
                    .or_else(|| mp.get("id").and_then(Value::as_str))
                    .or_else(|| mp.as_str())
            })
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        grouped.entry(mac).or_default().push(MeshHit {
            ts_ms: *ts_ms,
            id: id.clone(),
            key: key.to_string(),
            is_meshed,
            parent,
        });
    }

    for (device_mac, mut hits) in grouped {
        // The id breaks ties only so the output is deterministic. `ties`
        // keeps that arbitrary order from being read as chronology.
        hits.sort_by(|a, b| a.ts_ms.cmp(&b.ts_ms).then_with(|| a.id.cmp(&b.id)));
        let ties = TimestampTies::of(&hits.iter().map(|h| h.ts_ms).collect::<Vec<_>>());

        struct MeshFlip {
            start_ts: u64,
            end_ts: u64,
            first_idx: usize,
            second_idx: usize,
        }
        let mut flips: Vec<MeshFlip> = Vec::new();
        for i in 0..hits.len().saturating_sub(1) {
            if ties.ordered(i)
                && hits[i].is_meshed != hits[i + 1].is_meshed
                && hits[i + 1].ts_ms.saturating_sub(hits[i].ts_ms) <= TWENTY_FOUR_HOURS_MS
            {
                flips.push(MeshFlip {
                    start_ts: hits[i].ts_ms,
                    end_ts: hits[i + 1].ts_ms,
                    first_idx: i,
                    second_idx: i + 1,
                });
            }
        }

        let mut best_flips: usize = 0;
        let mut best_range: Option<(usize, usize)> = None;
        let mut lo = 0usize;
        for hi in 0..flips.len() {
            while lo < hi
                && flips[hi].end_ts.saturating_sub(flips[lo].start_ts) > TWENTY_FOUR_HOURS_MS
            {
                lo += 1;
            }
            let win_flips = hi - lo + 1;
            if win_flips > best_flips {
                best_flips = win_flips;
                best_range = Some((lo, hi));
            }
        }

        if best_flips < MIN_FLIPS_24H {
            // Tied transitions were left out above. If they could have
            // carried the count over the threshold, "no finding" is a guess.
            if ties.events() > 0 && best_flips + ties.uncounted_pairs() >= MIN_FLIPS_24H {
                let name = names.get(&device_mac).cloned();
                report.indeterminate.push(Indeterminate {
                    rule: RULE_MESH_BACKHAUL,
                    subject: Some(Subject::Device {
                        mac: device_mac,
                        name,
                    }),
                    reason: format!(
                        "{} mesh transition event(s) for this device share a timestamp with \
                         another, and the feed does not order events within a millisecond. \
                         Transitions in a known order show at most {best_flips} direction \
                         flip(s) in any 24 hours (threshold {MIN_FLIPS_24H}); the tied events \
                         could add up to {} more, so mesh flapping can be neither reported nor \
                         ruled out",
                        ties.events(),
                        ties.uncounted_pairs()
                    ),
                });
            }
            continue;
        }

        let (best_lo, best_hi) = best_range.expect("best_flips >= 3 implies non-empty range");
        let first_ts = flips[best_lo].start_ts;
        let last_ts = flips[best_hi].end_ts;
        let mut episode_indices: BTreeSet<usize> = BTreeSet::new();
        for flip in &flips[best_lo..=best_hi] {
            episode_indices.insert(flip.first_idx);
            episode_indices.insert(flip.second_idx);
        }
        let transitions_in_win = episode_indices.len();
        let degraded_stream = stream.gaps > 0 || stream.anomalies > 0;
        let (severity, confidence) = if degraded_stream {
            (Severity::Info, Confidence::Medium)
        } else {
            (Severity::Warn, Confidence::High)
        };
        let distinct_keys: BTreeSet<&str> = episode_indices
            .iter()
            .map(|&idx| hits[idx].key.as_str())
            .collect();
        let keys_joined: String = distinct_keys.into_iter().collect::<Vec<_>>().join(", ");
        let parents: BTreeSet<&str> = episode_indices
            .iter()
            .filter_map(|&idx| hits[idx].parent.as_deref())
            .collect();

        let mut rest = vec![
            Evidence::at(
                "peak 24h window",
                format!(
                    "{} .. {} ({best_flips} STOP_MESH <-> MESHED direction flip(s), \
                     {transitions_in_win} alternating transition(s))",
                    crate::quiet::fmt_utc_ms(first_ts),
                    crate::quiet::fmt_utc_ms(last_ts)
                ),
                "events/all.jsonl",
            ),
            Evidence::at("event keys", keys_joined, "events/all.jsonl"),
        ];
        if !parents.is_empty() {
            rest.push(Evidence::at(
                "mesh parent(s)",
                parents.into_iter().collect::<Vec<_>>().join(", "),
                "events/all.jsonl",
            ));
        }
        if ties.events() > 0 {
            rest.push(Evidence::at(
                "transitions left out",
                format!(
                    "{} mesh transition event(s) for this device share a timestamp with \
                     another; their order is unknown, so they are not counted as flips",
                    ties.events()
                ),
                "events/all.jsonl",
            ));
        }
        if degraded_stream {
            rest.push(Evidence::at(
                "event stream integrity",
                format!(
                    "stream had {} gap(s) and {} malformed line(s) — severity/confidence capped \
                     at Info/Medium",
                    stream.gaps, stream.anomalies
                ),
                "events/all.jsonl",
            ));
        }

        let name = names.get(&device_mac).cloned();
        report.findings.push(Finding::new(
            RULE_MESH_BACKHAUL,
            SleClass::ApHealth,
            severity,
            confidence,
            Subject::Device {
                mac: device_mac,
                name,
            },
            format!(
                "{best_flips} STOP_MESH <-> MESHED direction flip(s) ({transitions_in_win} \
                 alternating mesh link transition(s)) observed within a 24-hour window. Repeated \
                 mesh flapping is consistent with an intermittent wired uplink, unstable PoE \
                 power, marginal wireless backhaul SNR, or parent AP reboots — and event \
                 testimony alone cannot separate those causes"
            ),
            Evidence::at(
                "mesh flap direction flips (24h)",
                format!("{best_flips} flips ({transitions_in_win} transitions)"),
                "events/all.jsonl",
            ),
            rest,
            "correlate event timestamps against wired port flaps, PoE logs, and planned AP \
             firmware updates or reboots; if transitions only occurred during maintenance, this \
             is not an ongoing backhaul fault"
                .to_string(),
        ));
    }
}

/// Device chassis/board temperature elevation (absolute threshold + longitudinal
/// 15°C rise over baseline when >= 12 clocked samples are available).
#[derive(Clone)]
struct TempObs {
    stamp_id: u32,
    device_name: Option<String>,
    temp_c: f64,
}

impl PartialEq for TempObs {
    fn eq(&self, other: &Self) -> bool {
        self.temp_c.to_bits() == other.temp_c.to_bits()
    }
}

#[derive(Default)]
pub(super) struct DeviceTempAcc {
    any_stat_device: bool,
    by_dev_clocked: BTreeMap<String, BTreeMap<u64, Cotemporal<TempObs>>>,
}

impl DeviceTempAcc {
    pub(super) fn push(&mut self, ts_ms: u64, stamp_id: u32, devs: &[crate::fields::DeviceHealth]) {
        self.any_stat_device = true;
        for dev in devs {
            if dev.has_temperature == Some(true)
                && let Some(t) = dev.general_temperature_c
                && t.is_finite()
            {
                Cotemporal::push(
                    self.by_dev_clocked.entry(dev.mac.clone()).or_default(),
                    ts_ms,
                    TempObs {
                        stamp_id,
                        device_name: dev.name.clone(),
                        temp_c: t,
                    },
                );
            }
        }
    }

    pub(super) fn finish(
        mut self,
        stamps: &[String],
        newest: Option<(u32, &Map<String, Value>)>,
        ruleset: &crate::ruleset::Ruleset,
        report: &mut CheckReport,
    ) {
        let warn_c = ruleset.thresholds.device_temp_warn_c();
        let info_c = warn_c - 10.0;

        let mut newest_by_dev: BTreeMap<String, TempObs> = BTreeMap::new();
        if let Some((newest_stamp_id, newest_responses)) = newest
            && let Some(devs) = devices(newest_responses)
        {
            self.any_stat_device = true;
            for dev in devs {
                if dev.has_temperature == Some(true)
                    && let Some(t) = dev.general_temperature_c
                    && t.is_finite()
                {
                    newest_by_dev.insert(
                        dev.mac.clone(),
                        TempObs {
                            stamp_id: newest_stamp_id,
                            device_name: dev.name,
                            temp_c: t,
                        },
                    );
                }
            }
        }
        let any_stat_device = self.any_stat_device;
        let mut by_dev_clocked = self.by_dev_clocked;

        if !any_stat_device {
            report.indeterminate.push(Indeterminate {
                rule: RULE_DEVICE_TEMP,
                subject: None,
                reason: "stat/device absent from this log — device temperature unknowable"
                    .to_string(),
            });
            return;
        }

        let all_macs: BTreeSet<String> = by_dev_clocked
            .keys()
            .chain(newest_by_dev.keys())
            .cloned()
            .collect();

        if all_macs.is_empty() {
            report.indeterminate.push(Indeterminate {
                rule: RULE_DEVICE_TEMP,
                subject: None,
                reason: "no device in stat/device reports has_temperature == true with a finite \
                     general_temperature reading"
                    .to_string(),
            });
            return;
        }

        report.rules_evaluated.insert(RULE_DEVICE_TEMP);

        for mac in all_macs {
            let mut resolved_series: Vec<(u64, TempObs)> = Vec::new();
            let mut conflicts = 0usize;
            if let Some(obs_by_ts) = by_dev_clocked.remove(&mac) {
                let (r, c) = resolve_cotemporal(obs_by_ts);
                resolved_series = r;
                conflicts = c;
            }
            let latest = newest_by_dev
                .get(&mac)
                .cloned()
                .or_else(|| resolved_series.last().map(|(_, o)| o.clone()));
            let Some(latest) = latest else {
                continue;
            };

            let trend_stats: Option<(f64, f64, f64, u64, u64)> = if resolved_series.len() >= 12
                && let (Some((first_ts, _)), Some((last_ts, _))) =
                    (resolved_series.first(), resolved_series.last())
            {
                let split = resolved_series.len() - 3;
                let base_vals: Vec<f64> = resolved_series[..split]
                    .iter()
                    .map(|(_, o)| o.temp_c)
                    .collect();
                let recent_vals: Vec<f64> = resolved_series[split..]
                    .iter()
                    .map(|(_, o)| o.temp_c)
                    .collect();
                let base_med = exact_median(&base_vals);
                let recent_med = exact_median(&recent_vals);
                let rise = recent_med - base_med;
                Some((base_med, recent_med, rise, *first_ts, *last_ts))
            } else {
                None
            };

            let high_abs = latest.temp_c >= warn_c;
            let trend_rise = trend_stats.filter(|(_, _, rise, _, _)| *rise >= 15.0);
            let warm_info = !high_abs && latest.temp_c >= info_c;

            if !high_abs && trend_rise.is_none() && !warm_info {
                continue;
            }

            let (severity, confidence, reason_desc) = if high_abs {
                (
                    Severity::Warn,
                    Confidence::High,
                    format!(
                        "latest general_temperature {:.1}°C >= warn threshold {warn_c:.1}°C",
                        latest.temp_c
                    ),
                )
            } else if let Some((base_med, recent_med, rise, _, _)) = trend_rise {
                (
                    Severity::Warn,
                    Confidence::Medium,
                    format!(
                        "recent 3-sample median {:.1}°C rose +{rise:.1}°C above prior baseline median \
                     {base_med:.1}°C (>= +15.0°C self-relative rise)",
                        recent_med
                    ),
                )
            } else {
                (
                    Severity::Info,
                    Confidence::High,
                    format!(
                        "latest general_temperature {:.1}°C within 10°C of warn threshold \
                     ({info_c:.1}°C..{warn_c:.1}°C)",
                        latest.temp_c
                    ),
                )
            };

            let mut rest = vec![
                Evidence::at(
                    "threshold in force (thresholds.device_temp_warn_c)",
                    format!("{warn_c:.1}°C (Info band >= {info_c:.1}°C)"),
                    "config",
                ),
                Evidence::at(
                    "latest snapshot",
                    format!(
                        "{:.1}°C ({})",
                        latest.temp_c, stamps[latest.stamp_id as usize]
                    ),
                    "stat_device",
                ),
            ];
            if let Some((base_med, recent_med, rise, first_ts, last_ts)) = trend_stats {
                rest.push(Evidence::at(
                    "baseline vs recent median",
                    format!(
                        "baseline={base_med:.1}°C, recent_3={recent_med:.1}°C (delta={rise:+.1}°C \
                     across {} samples, {} .. {})",
                        resolved_series.len(),
                        crate::quiet::fmt_utc_ms_exact(first_ts),
                        crate::quiet::fmt_utc_ms_exact(last_ts),
                    ),
                    "stat_device",
                ));
            }
            if conflicts > 0 {
                rest.push(Evidence::at(
                    "co-temporal conflicts dropped",
                    format!(
                        "{conflicts} timestamp(s) had conflicting co-temporal temperature readings \
                     and were dropped as unorderable"
                    ),
                    "series",
                ));
            }

            report.findings.push(Finding::new(
            RULE_DEVICE_TEMP,
            SleClass::ApHealth,
            severity,
            confidence,
            Subject::Device {
                mac,
                name: latest.device_name,
            },
            format!(
                "device temperature elevated: {reason_desc}. Elevated chassis/SoC temperature is \
                 consistent with restricted enclosure airflow, failed fan, high PoE load, or high \
                 ambient temperature — and this single sensor cannot distinguish ambient heat \
                 from an internal thermal fault"
            ),
            Evidence::at(
                "general_temperature",
                format!("{:.1}°C", latest.temp_c),
                "stat_device",
            ),
            rest,
            "verify ambient room/closet temperature, enclosure ventilation, and PoE load against \
             the device's rated operating temperature; if temperature drops when ventilation is \
             restored or ambient cools, the cause is environmental rather than hardware failure"
                .to_string(),
        ));
        }
    }
}
