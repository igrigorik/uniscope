# Rule Explainers: why Wi-Fi defies intuition

Wi-Fi operates in unlicensed radio spectrum, requires no central scheduler, and lets any device transmit whenever the airwaves sound quiet ("listen before you speak," or CSMA/CA). That simplicity made 802.11 ubiquitous — and it is also why intuitive fixes ("turn transmit power to High," "widen the channel to 160 MHz," "enable every roaming knob") regularly make a wireless network *worse*.

`uniscope check` evaluates 36 deterministic rules across RF governance, channel capacity, client coverage and throughput, roaming, wired/PoE/mesh health, and the gateway WAN uplink. Every rule produces a **finding with evidence and a falsifier**, never a black-box verdict — and when a rule lacks the data to judge honestly, it reports **`INDET`** instead of calling the network "healthy."

In the terminal, inspect any single rule's explainer directly:

```sh
uniscope check --explain governance.tx_power_band_imbalance
```

Related pages: [`commands.md`](../commands.md) · [`symptoms.md`](../symptoms.md) · [`config.md`](../config.md) · [`experiments.md`](../experiments.md) · [`operations.md`](../operations.md)

## Governance & WLAN (`governance.md`)

Settings and collector invariants checked against the newest snapshot (plus recurring radar history). Start here before blaming interference: misconfigured power, channel width, or aggressive kick thresholds create the exact symptoms people attribute to "bad Wi-Fi."

| Rule | Scope | One-line summary |
|---|---|---|
| [`governance.channel_auto`](governance.md#governancechannel_auto) | predicate | Why `"auto"` channel selection hands your spectrum plan to an unscheduled background guess |
| [`governance.channel_not_in_effect`](governance.md#governancechannel_not_in_effect) | predicate | Configured channel vs. actual operating channel (DFS radar moves, mesh locks, unapplied config) |
| [`governance.width_not_in_effect`](governance.md#governancewidth_not_in_effect) | predicate | Configured channel width (`ht`) vs. operating width (`bw`) |
| [`governance.tx_power_auto_or_max`](governance.md#governancetx_power_auto_or_max) | predicate | Why maximum AP transmit power creates one-way "megaphone vs. whisper" link asymmetry on multi-AP sites |
| [`governance.tx_power_band_imbalance`](governance.md#governancetx_power_band_imbalance) | predicate | Why equal 2.4 GHz and 5 GHz transmit power pushes dual-band clients onto the slower 2.4 GHz band |
| [`governance.band_2g_overlap_risk`](governance.md#governanceband_2g_overlap_risk) | predicate | 2.4 GHz channels off `1 / 6 / 11` (adjacent-channel interference) or 40 MHz width in a 3-channel band |
| [`governance.min_rssi_active`](governance.md#governancemin_rssi_active) | predicate | Why AP-side minimum-RSSI disassociation kicks cause sudden drops when cells aren't tuned first |
| [`governance.wlan_roaming_assistant_active`](governance.md#governancewlan_roaming_assistant_active) | predicate | SSID-level Roaming Assistant thresholds and the advisory-BTM vs. hard-kick trade-off |
| [`governance.wlan_protocol_hygiene`](governance.md#governancewlan_protocol_hygiene) | predicate | Five SSID airtime & compatibility checks: SSID count bloat, 802.11b rates, DTIM 1, `802.11r` without `11k`, and WPA2-only required PMF |
| [`governance.optimizer_state`](governance.md#governanceoptimizer_state) | predicate | Tracking UniFi's nightly channel/radio optimizer (`radio_ai`) so silent auto-changes don't surprise you |
| [`governance.firmware_skew`](governance.md#governancefirmware_skew) | predicate | Identical hardware models running different firmware versions on the same site |
| [`governance.dfs_radar_recurring`](governance.md#governancedfs_radar_recurring) | measurement | Repeated DFS radar detections forcing 30-minute channel evacuations |
| [`governance.collector_behind_binary`](governance.md#governancecollector_behind_binary) | predicate | Scheduled collector binary is older than the `uniscope` binary analyzing its snapshots |
| [`governance.collector_transport_failures`](governance.md#governancecollector_transport_failures) | predicate | Recent `collect` runs failing against the controller (`collector_runs.jsonl`) |

## Capacity & Interference (`capacity.md`)

Shared-medium contention: Wi-Fi is a half-duplex party line where your own APs, your neighbors' APs, and non-Wi-Fi 2.4/5 GHz transmitters all compete for the same airtime.

| Rule | Scope | One-line summary |
|---|---|---|
| [`capacity.own_site_channel_overlap`](capacity.md#capacityown_site_channel_overlap) | predicate | Two or more wired APs on your own site sharing overlapping spectrum |
| [`capacity.neighbor_cci_strong`](capacity.md#capacityneighbor_cci_strong) | predicate | Strong neighboring Wi-Fi networks (`>= -72 dBm`) overlapping your operating channel |
| [`capacity.ap_retry_share`](capacity.md#capacityap_retry_share) | measurement | Sustained Link-Layer frame retry share from hourly AP controller buckets (`report_hourly_ap`) |
| [`capacity.radio_tx_retry_sustained`](capacity.md#capacityradio_tx_retry_sustained) | measurement | Per-radio sustained transmit retry percentage across snapshots (`stat_device`) |
| [`capacity.airtime_not_self_sustained`](capacity.md#capacityairtime_not_self_sustained) | measurement | Sustained channel utilization that isn't your radio's own TX/RX — and why CCA under-counts non-Wi-Fi interferers |

## Coverage & Throughput (`coverage-throughput.md`)

What individual wireless clients experience at the physical layer — separating genuine RF dead spots from idle power-saving rate drops and vantage illusions.

| Rule | Scope | One-line summary |
|---|---|---|
| [`coverage.classification`](coverage-throughput.md#coverageclassification) | predicate | Epistemic self-check: how many `stat_device` fields are classified telemetry vs. watched as configuration |
| [`coverage.client_signal_sustained`](coverage-throughput.md#coverageclient_signal_sustained) | measurement | Clients with sustained weak AP-received signal (`<= -72 dBm`) across settled hourly buckets |
| [`throughput.client_rate_concentrated_low`](coverage-throughput.md#throughputclient_rate_concentrated_low) | measurement | Clients spending `>= 80%` of snapshots at `<= 6 Mbps` PHY rates (weak signal vs. idle power-save) |
| [`throughput.client_tx_retry_sustained`](coverage-throughput.md#throughputclient_tx_retry_sustained) | measurement | Clients with sustained high TX retries (`>= 20%`) or AP-pinning (`fixed_ap_enabled`) at weak signal |

## Roaming (`roaming.md`)

How mobile devices move (or fail to move) between access points — governed by client-side algorithms rather than the controller.

| Rule | Scope | One-line summary |
|---|---|---|
| [`roaming.client_alternate_ap_observed`](roaming.md#roamingclient_alternate_ap_observed) | measurement | Client observed at weak signal on one AP while another AP on the site has heard it `>= 6 dB` stronger |
| [`roaming.client_ping_pong`](roaming.md#roamingclient_ping_pong) | measurement | Rapid A↔B back-and-forth roaming alternations within an hour (hot overlap vs. weak boundary vs. kick loops) |
| [`roaming.client_roam_sticky_or_degraded`](roaming.md#roamingclient_roam_sticky_or_degraded) | measurement | Clients clinging until `<= -78 dBm` before roaming, or repeatedly roaming to a *weaker* AP |

## AP & Wired Health (`ap-health.md`)

Why `uniscope` inspects cables, switches, PoE, CPU, temperature, and wireless mesh links: **a degraded Ethernet cable or overloaded PoE switch feels indistinguishable from "bad Wi-Fi" to everyone on the SSID.**

| Rule | Scope | One-line summary |
|---|---|---|
| [`ap_health.uplink_speed_below_max`](ap-health.md#ap_healthuplink_speed_below_max) | predicate | Wired uplink negotiated below the port's capability (e.g., `100 Mbps` on a `1G`/`2.5G` port: bad cable vs. slower switch) |
| [`ap_health.poe_budget_high`](ap-health.md#ap_healthpoe_budget_high) | predicate | Switch PoE power draw approaching budget (`>= 75%` / `>= 85%`) or active port PoE fault |
| [`ap_health.port_speed_renegotiated`](ap-health.md#ap_healthport_speed_renegotiated) | measurement | Wired port downshifting link speed across snapshots (marginal termination, EMI, or sleeping peer) |
| [`ap_health.port_errors_or_flaps_climbing`](ap-health.md#ap_healthport_errors_or_flaps_climbing) | measurement | Climbing Ethernet RX/TX CRC errors, link-down flaps, or Spanning Tree (`STP`) topology changes |
| [`ap_health.cpu_elevated_above_baseline`](ap-health.md#ap_healthcpu_elevated_above_baseline) | measurement | Device CPU jumping `>= 25` percentage points above its own historical baseline |
| [`ap_health.device_temperature_elevated`](ap-health.md#ap_healthdevice_temperature_elevated) | measurement | Device thermal sensor at or above `85 °C` or its recent 3-sample median rising `>= 15 °C` above baseline |
| [`ap_health.device_reboot_observed`](ap-health.md#ap_healthdevice_reboot_observed) | measurement | Uptime resets across snapshots (power/PoE brownout, watchdog crash, or firmware update) |
| [`ap_health.vap_anomalies_persistent`](ap-health.md#ap_healthvap_anomalies_persistent) | measurement | Persistent per-SSID (`VAP`) controller anomaly counters across `>= 80%` of snapshots |
| [`ap_health.mesh_backhaul_degraded`](ap-health.md#ap_healthmesh_backhaul_degraded) | measurement | Wireless mesh backhaul at low SNR (`< 20 dB`), multi-hop relay, wired-to-mesh fallback, or mesh link flaps |

## WAN (`wan.md`)

Separating local Wi-Fi problems from upstream ISP latency, packet loss, and failover events.

| Rule | Scope | One-line summary |
|---|---|---|
| [`wan.health_degraded`](wan.md#wanhealth_degraded) | measurement | Gateway WAN subsystem outage, elevated echo-probe latency (`>= 50 ms`), packet drops, or WAN failover events |
