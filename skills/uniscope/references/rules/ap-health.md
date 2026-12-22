# AP & Wired Health Rules

Every frame a client sends over clean spectrum still has to cross an RJ45 jack, a PoE budget, a switch forwarding table, or a wireless mesh hop before it reaches the gateway. When an Ethernet pair drops to 100BASE-TX, a switch sheds PoE under boot load, or an AP silently fails over to wireless mesh, clients still see full Wi-Fi bars while throughput collapses — making physical and device health the first layer to rule out before touching RF settings.

Back to [Rule Index](README.md) · Related: [commands](../commands.md) · [config](../config.md) · [symptoms](../symptoms.md)

## `ap_health.uplink_speed_below_max`

**A Wi-Fi 7 radio advertising 2400 Mbps over the air is still a 100 Mbps bottleneck if one marginal pin in its RJ45 termination forced Ethernet down to two pairs.**

### What's going on

1000BASE-T and 2.5GBASE-T require all four twisted pairs (all eight pins of an RJ45 connector) operating simultaneously. If a single conductor on pair 3 or 4 is nicked, oxidized, or poorly punched down on a keystone jack, IEEE 802.3 auto-negotiation falls back to two-pair 100BASE-TX (`100 Mbps`) while keeping the link `up` and delivering PoE power normally. Over the air, beacons and MCS negotiation remain pristine, so wireless clients associate at multi-hundred-megabit PHY rates and hit an invisible brick wall at the AP's Ethernet port. Conversely, an AP with a `2500 Mbps` port plugged into a `1000 Mbps` PoE switch also negotiates below its local port ceiling without any physical fault.

### What `uniscope` checks

- **Surface & fields:** Newest `stat_device` snapshot: `uplink.type`, `uplink.up`, `uplink.speed`, and `uplink.max_speed` (Mbps).
- **Predicate & severity:** Evaluates wired devices (`uplink.type == "wire"`) with `uplink.up == true`, `uplink.speed > 0`, and `uplink.max_speed > 0`, emitting `Warn` (`Medium` confidence) when `uplink.speed < uplink.max_speed`. Confidence is `Medium` because `uplink.max_speed` reflects the *local* interface or SFP+ cage ceiling, not the upstream peer's capability. Wireless mesh children (`uplink.type == "wireless"`) are skipped cleanly.
- **When `INDET`:** `stat_device` is absent or empty; a wired uplink is down (`uplink.up == false` or `uplink.speed == 0`, since down ports report placeholder `0` or `10 Mbps`, observed on live UniFi controllers), lacks `uplink.up == true`, lacks positive `uplink.speed`/`uplink.max_speed`, or carries an unrecognized `uplink.type`.

### Best practice & how to reason about it

- **Treat `100 Mbps` on modern gear as a cable fault until proven otherwise:** Inspect upstream switch port speeds, re-seat or swap patch cords, and test the horizontal run with a pinout/pair tester.
- **When NOT to touch anything:** A 2.5GbE AP fed by a 1GbE PoE switch, a 1G SFP transceiver in a 10G SFP+ cage, or a 1G ISP ONT on a multi-gig WAN port legitimately negotiates below `uplink.max_speed`. Check `uplink peer` in the finding's evidence and `PEER` in `uniscope inspect ports`, verify the peer's hardware port speed, and annotate intentional speed ceilings in `config.toml` via a rule-scoped `[[context]]` note (`match = "aa:bb:cc:dd:ee:01"`, `rule = "ap_health.uplink_speed_below_max"`, `text = "Fed by 1GbE switch"` — omit `accepted = true` if you still want exit-code alerts should the cable later drop to `100 Mbps`):

```sh
uniscope inspect ports
```

## `ap_health.poe_budget_high`

**Steady-state PoE wattage hides cold-boot inrush: a switch running comfortably at 85% budget in the afternoon can shed AP ports overnight when a firmware update reboots radios in unison.**

### What's going on

IEEE 802.3af/at/bt Power over Ethernet negotiates power classes via DC resistance signatures and LLDP-MED, yet steady-state draw is much lower than peak demand. Multi-radio Wi-Fi 6E/7 APs spike during boot calibration and high-duty TX bursts, and PoE cameras jump several watts the instant dusk triggers IR illuminators. When total draw crosses a switch PSU's ceiling — or a shorted pair or non-PoE load faults an enabled PoE port — the switch cuts power by port priority, producing intermittent AP reboots that users report as "the Wi-Fi keeps vanishing."

### What `uniscope` checks

- **Surface & fields:** Newest `stat_device` snapshot: switch-level `total_used_power` and `total_max_power` (watts), plus per-port `port_table[]` `poe_enable`, `poe_good`, and `poe_power`.
- **Math & severities:** Computes budget utilization `total_used_power / total_max_power` (when `total_max_power > 0`) and inspects active PoE ports where `poe_enable == true` and `poe_good` is present — disabled PoE ports routinely report `poe_good == false` and are ignored (observed on live UniFi controllers). Emits `Warn` (`High` confidence) when utilization is `>= 85%` or any active port has `poe_enable == true` and `poe_good == false`; emits `Info` (`High` confidence) at `75%..85%` utilization with no port faults.
- **When `INDET`:** `stat_device` is absent or empty, no device reports `total_max_power > 0` or active PoE ports, or devices omit `port_table`.

### Best practice & how to reason about it

- **Keep steady-state PoE load below 75%–80%:** Leaving 20%+ headroom absorbs simultaneous cold-boots after a mains power blink without brownouts; offload one high-draw AP to a PoE+/PoE++ injector or second switch if utilization crowds 85%.
- **When NOT to replace hardware:** If `poe_good == false` fires on a port feeding a self-powered switch or non-PoE device, simply turn PoE off on that port profile; if utilization sits at 78% with fixed-draw indoor APs and no IR cameras, document the budget in `[[context]]` after checking per-port draw:

```sh
uniscope inspect ports
```

## `ap_health.port_speed_renegotiated`

**A port that held 2.5G or 1G yesterday and holds 100 Mbps today proves the peer and cable once supported full speed — narrowing the suspect list to a degrading link, a swapped peer, or Wake-on-LAN sleep.**

### What's going on

A single-snapshot speed check cannot tell a 100 Mbps printer from a damaged Gigabit run, whereas longitudinal port history catches actual step-downs (`2500 -> 1000` or `1000 -> 100 Mbps`) while `up == true`. One crucial protocol distinction separates benign from broken: IEEE 802.3az Energy-Efficient Ethernet (EEE) enters Low Power Idle *at the negotiated line rate* without changing link speed, whereas ACPI S3/S5 sleep and Wake-on-LAN (WoL) standby NICs deliberately renegotiate down to `10` or `100 Mbps` while asleep. On an always-awake AP uplink or switch trunk, however, a downward step points directly to marginal cabling, connector oxidation, or thermal creep.

### What `uniscope` checks

- **Surface & fields:** Longitudinal `stat_device` `port_table[]` (`port_idx`, `name`, `up`, `speed`) across `>= 2` clocked snapshots.
- **Math & severity:** Collects resolved observations per `(device_mac, port_idx)` where `up == true` and `speed > 0` (ignoring `up != true` and `speed == 0` register races or link-down `0`/`10 Mbps` placeholders, Measured; co-temporal conflicts are dropped). Tracks the latest consecutive downward step (`next.speed < prev.speed`) across `>= 2` `up == true` samples and emits `Info` (`Medium` confidence) with the exact UTC transition bracket.
- **When `INDET`:** Fewer than 2 clocked snapshots carry `port_table`, zero ports have `>= 2` comparable `up == true` (`speed > 0`) observations, sibling ports are under-sampled or lack `port_idx`, or co-temporal timestamps conflict.

### Best practice & how to reason about it

- **Separate infrastructure trunks from sleeping endpoints:** Severity is intentionally `Info` because client access ports feeding desktops, docks, Apple TVs, or game consoles routinely downshift to `10`/`100 Mbps` every night for Wake-on-LAN — do nothing if the port returns to full speed when the host wakes.
- **Act immediately on AP or switch uplinks:** Infrastructure devices do not enter WoL sleep; if an AP or inter-switch port steps down and stays down, re-terminate or replace the patch cable and verify recovery with `uniscope inspect ports`.

## `ap_health.port_errors_or_flaps_climbing`

**Ethernet FCS errors and Spanning Tree flaps drop frames silently beneath IP and Wi-Fi — making a cracked patch cord or L2 loop look exactly like "every AP stalled at once."**

### What's going on

Corrupted Ethernet frames fail their 32-bit CRC/FCS check (`rx_errors`, `tx_errors`) and are discarded in switch silicon before reaching the radio, forcing end-to-end TCP timeouts while Wi-Fi retry counters stay low. Physical link flaps (`link_down_count`) and Spanning Tree Protocol transitions (`stp_state_changes`) cut deeper: every STP topology change flushes switch MAC forwarding tables and pauses port forwarding during convergence, freezing traffic site-wide even on clean RF channels.

### What `uniscope` checks

- **Surface & fields:** Longitudinal `stat_device` `port_table[]` (`port_idx`, `rx_errors`, `tx_errors`, `link_down_count`, `stp_state`, `stp_state_changes`) paired with device `uptime` across `>= 2` clocked snapshots.
- **Math & severities:** Computes counter deltas only across consecutive clocked pairs where device `uptime` did *not* decrease (skipping reboots so counter resets never fabricate deltas). Emits `Warn` (`High` confidence) if `rx_errors`/`tx_errors` climb across `>= 2` non-reboot intervals or sum to `>= +10` errors, `link_down_count` climbs by `>= +2`, `stp_state_changes` climbs by `>= +2`, or latest `stp_state == "blocking"` accompanies `stp_state_changes` delta `> 0`. Emits `Info` (`High` confidence) when latest `stp_state == "blocking"` has zero error, flap, or STP churn deltas.
- **When `INDET`:** Fewer than 2 clocked snapshots carry `port_table`, no port has `>= 2` resolved telemetry observations, or sibling devices/ports lack `port_table` or sufficient samples.

### Best practice & how to reason about it

- **Follow the direction of errors and flaps:** Rising `rx_errors` indict the remote transmitter, SFP optic, or incoming cable pairs; rising `stp_state_changes` point to an accidental L2 loop, a dual-homed dock, or wireless/wired Sonos bridging.
- **When NOT to change anything:** A standing `Info` finding for `stp_state == "blocking"` with `+0` state changes is healthy behavior on an intentional redundant uplink, and `+2` `link_down_count` on a desk port often just means a user unplugged a laptop. Inspect port counters before touching topology:

```sh
uniscope inspect ports
```

## `ap_health.cpu_elevated_above_baseline`

**A switch idling at 57% CPU can be completely healthy while an AP sitting at 40% CPU is wedged in a daemon loop — so the only honest baseline for a device is its own history.**

### What's going on

UniFi hardware spans wildly different SoCs and daemon footprints: managed switches running L3/telemetry processes routinely idle near 55%–60% CPU, whereas access points typically hover around 5%–15% (observed on live UniFi controllers). Any static universal threshold requires a brittle per-model table that breaks on new firmware. Yet when a device's CPU jumps far above *its own* norm — from an IDS/IPS traffic surge, a stuck `mcad` inform loop, or a firmware regression — management frames, WPA handshakes, and packet forwarding suffer queuing jitter even when spectrum is empty.

### What `uniscope` checks

- **Surface & fields:** Longitudinal `stat_device` `device.cpu_pct` via `SeriesIndex` across `>= 12` usable clocked snapshots (`in_progress == false`).
- **Math, threshold & severity:** Splits a device's usable series into the newest `3` samples (`recent`) and all preceding `>= 9` samples (`baseline`), computing exact medians for each. Emits `Warn` (`Medium` confidence) when `recent_median - baseline_median >= thresholds.cpu_baseline_delta_pct` (default `25.0` percentage points). Note baseline contamination: an elevation persisting past half the baseline corpus eventually pulls the baseline median up and masks itself.
- **When `INDET`:** Fewer than 12 clocked snapshots exist in the log, no `stat_device` rows appear, or a device has `< 12` usable CPU samples.

### Best practice & how to reason about it

- **Rule out sampling aliasing before rebooting:** Nightly or hourly snapshots can align with periodic cron bursts, backups, or speedtests; check `sys_stats.loadavg_15` and collect off-cadence snapshots to verify sustained load.
- **When NOT to intervene:** Expected workload shifts — such as enabling IDS/IPS on a gateway or hosting a busy guest event — legitimately raise steady CPU; raise `cpu_baseline_delta_pct` under `[thresholds]` in `config.toml` if needed, and inspect the device's curve first:

```sh
uniscope series --metric device.cpu_pct --subject aa:bb:cc:dd:ee:01
```

## `ap_health.device_temperature_elevated`

**Fanless switches and ceiling APs use their chassis as the heatsink — a +15 °C jump above baseline catches a blocked vent or failing regulator long before silicon hits thermal shutdown.**

### What's going on

Compact PoE switches, gateways, and high-chain-count APs dissipate substantial heat passively through aluminum enclosures. Sustained thermal stress throttles SoC clocks, degrades RF power-amplifier linearity, accelerates capacitor wear, and eventually triggers protective reboots. Because a gateway in a ventilated rack might sit at 52 °C while a desktop switch runs at 68 °C, combining an absolute ceiling with a self-relative baseline catches both dangerous peak heat and sudden environmental changes — though a single board thermistor cannot separate summer attic heat from an internal hardware fault.

### What `uniscope` checks

- **Surface & fields:** `stat_device` `has_temperature == true` and finite `general_temperature` (°C) on the newest snapshot plus resolved clocked history.
- **Math, thresholds & severities:** Checks `thresholds.device_temp_warn_c` (default `85.0` °C) and, when `>= 12` clocked samples exist, compares the newest `3`-sample median against the prior `>= 9`-sample baseline median. Emits `Warn` (`High` confidence) when latest temperature is `>= 85.0` °C, `Warn` (`Medium` confidence) when the 3-sample median rises `>= +15.0` °C above baseline, or `Info` (`High` confidence) in the 10 °C pre-warning band (`75.0..85.0` °C by default).
- **When `INDET`:** `stat_device` is absent, or zero devices report `has_temperature == true` with a finite `general_temperature` (many AP models omit chassis sensors).

### Best practice & how to reason about it

- **Start with airflow and physical stacking:** Never stack fanless PoE switches directly on top of gateways or modems; leaving even 2–3 cm of air gap or opening a closed media cabinet often drops chassis temperatures by 10–15 °C.
- **When NOT to worry:** UniFi switches and gateways commonly idle between 55 °C and 75 °C; a steady `Info` reading at `77 °C` in a warm closet with flat history may need no action, or you can adjust `device_temp_warn_c` under `[thresholds]` in `config.toml` for rated high-ambient installations.

## `ap_health.device_reboot_observed`

**After a crash or PoE brownout, freshly zeroed device counters look spotless — only a backward step in `uptime` across snapshots proves the device cold-booted while you weren't looking.**

### What's going on

When an AP or switch reboots unexpectedly, every associated client drops for 60–120 seconds, roams onto distant neighbors, and often sticks there long after the AP returns. Vendor event streams do not reliably log hard power cuts or kernel watchdog resets, whereas snapshot `uptime` deltas catch the reset directly from state. One measurement trap matters on live UniFi controllers: inform extrapolation jitter routinely steps `stat_device` `uptime` *backward* by 1–39 seconds without any reboot (observed on live UniFi controllers), and transient controller disconnects zero out placeholder rows while the AP keeps forwarding traffic uninterrupted.

### What `uniscope` checks

- **Surface & fields:** Longitudinal `stat_device` `state` and `uptime` (seconds) across `>= 2` clocked snapshots.
- **Math & severities:** Retains only online observations (`state == 1` and `uptime > 0`, dropping offline placeholders and unorderable co-temporal conflicts) and flags consecutive pairs where `prev.uptime - next.uptime >= 120` seconds (`REBOOT_UPTIME_JITTER_TOLERANCE_SECS`). Emits `Info` (`High` confidence) for `1` observed reboot and `Warn` (`High` confidence) for `>= 2` reboots. Blind spot: if `snapshot_interval > prev.uptime`, an early reboot can count past `prev.uptime` before the next snapshot and go unseen.
- **When `INDET`:** Fewer than 2 clocked `stat_device` snapshots exist, zero devices have `>= 2` online (`state == 1`, `uptime > 0`) observations, sibling devices have `< 2` observations, or co-temporal timestamps conflict.

### Best practice & how to reason about it

- **Correlate against firmware changes and events before chasing ghosts:** A single `Info` reboot during a maintenance window or firmware rollout is expected — verify via `history` whether `version` changed across the bracket, and check the UniFi Console event log for an admin restart or `FIRMWARE_UPDATED_V2` inside that bracket before suspecting hardware.
- **Investigate repeated (`Warn`) or unscheduled resets:** If `version` held steady and no admin restart appears in the controller log, check `ap_health.poe_budget_high` and upstream switch port flaps:

```sh
uniscope history --since 24h "*version*"
uniscope check --since 24h --rule "ap_health.*"
```

## `ap_health.vap_anomalies_persistent`

**Controller "anomaly" bar charts bundle real client pain together with idle IoT quirks over undocumented windows — useful as a smoke detector, never as a standalone verdict.**

### What's going on

Inside `stat_device` `vap_table[]`, UniFi firmware exports `reasons_bar_chart` and `anomalies_bar_chart` counters (`high_tcp_latency`, `high_wifi_retries`, association failure buckets, and similar heuristics). Two metrological hazards make single readings treacherous: first, their rolling aggregation window and internal thresholds are undocumented; second, empty VAPs (`num_sta == 0`) emit a synthetic sentinel object where every anomaly key is set to `1` (observed on live UniFi controllers). Even when genuine, these counters re-aggregate the exact physical phenomena already measured directly by airtime, retry, signal, and PHY-rate rules.

### What `uniscope` checks

- **Surface & fields:** Longitudinal `stat_device` `vap_table[]` (`bssid` or `(radio_name|radio, essid)`, `num_sta`, `reasons_bar_chart`, `anomalies_bar_chart`) across `>= 6` distinct clocked instants.
- **Math & severity:** Deduplicates co-temporal instants, strips empty-VAP sentinels (`num_sta == 0` with all `anomalies_bar_chart` values `== 1`), and requires `>= 6` usable chart observations on the VAP plus `>= 6` valued observations per key (absent/null keys are never counted as zero). Emits strictly `Info` (`Low` confidence) when a key is non-zero in `>= 80%` (`nonzero * 5 >= valued * 4`) of its valued observations.
- **When `INDET`:** Fewer than 6 clocked VAP instants exist, VAP rows lack `bssid` and `(radio, essid)` identity, a chart has `< 6` non-sentinel observations, non-zero counters appear in `< 6` valued samples, or co-temporal rows disagree.

### Best practice & how to reason about it

- **Use persistent chart hits only to guide direct inspection:** Severity and confidence are permanently capped at `Info` / `Low`; cross-reference the flagged radio against `capacity.ap_retry_share`, `throughput.client_tx_retry_sustained`, and `coverage.client_signal_sustained` via `uniscope check`.
- **When NOT to change anything:** Dozing battery IoT sensors delaying TCP ACKs and one phone lingering in the yard routinely light up `high_tcp_latency` across snapshots while active users have clean RF — if direct, windowed rules are quiet, leave the radio alone.

## `ap_health.mesh_backhaul_degraded`

**When a ceiling AP's Ethernet data pair fails while PoE stays live, UniFi can silently keep the AP online over wireless mesh — halving throughput per hop while masquerading as mysteriously sluggish Wi-Fi.**

### What's going on

Without a dedicated backhaul radio, wireless meshing turns an AP into a half-duplex store-and-forward repeater on the shared 5 GHz channel: one wireless hop roughly halves peak throughput and doubles airtime cost, while two or more hops (`uplink_depth >= 2`) compound contention and retry jitter across the cell. Even on sites designed to be 100% wired, an AP whose Ethernet link drops data pairs while retaining DC power will seamlessly mesh wirelessly if meshing is enabled. Mind a critical unit quirk in `stat_device`: `uplink.rssi` on a mesh uplink is positive SNR in `dB`, *not* negative `dBm` signal level (observed on live UniFi controllers).

### What `uniscope` checks

- **Surfaces & fields:** `stat_device` (`uplink.type`, `uplink_depth`, `uplink.rssi`, `uplink_ap_mac`) across clocked history and newest snapshot, plus `events/all.jsonl` (`DEVICE_MESHED*`, `DEVICE_STOP_MESH*`).
- **Predicates, thresholds & severities:** Snapshot check emits `Warn` (`High` confidence) if `uplink.type` flipped `"wire" -> "wireless"` across consecutive clocked snapshots (requiring an eligible wired baseline with no reported down indicator — `up != false`, `speed != 0`, and `port_idx >= 1` when reported — that either starts the device's observed series or holds for `>= 2` consecutive eligible samples, so 1-snapshot transients and non-1-based `port_idx <= 0` sentinels are ignored) or if `uplink.type == "wireless"` has `uplink_depth >= 2`, and `Warn` (`Medium` confidence) if wireless `uplink.rssi < thresholds.mesh_min_snr_db` (default `20.0` dB SNR). Event check emits `Warn` (`High` confidence, or `Info` / `Medium` if stream gaps/anomalies exist) on `>= 3` ordered `DEVICE_STOP_MESH <-> DEVICE_MESHED` direction flips (`>= 4` alternating transitions) within 24 hours.
- **When `INDET`:** `stat_device` is absent, no device reports `uplink.type`, `events/all.jsonl` is absent/unreadable, or same-millisecond timestamp ties could push sub-threshold flips to `>= 3`.

### Best practice & how to reason about it

- **Disable wireless meshing on fully wired sites:** Any expected-wired AP flipping `wire -> wireless` has a physical cable, keystone, or switch port fault — check `uniscope inspect ports` and repair the copper run rather than tuning Wi-Fi.
- **Design intentional mesh for single-hop, high-SNR line of sight:** Keep intentional mesh leaf APs (detached garages, outbuildings) at `uplink_depth == 1` with `uplink.rssi >= 25 dB`, or tune `mesh_min_snr_db` under `[thresholds]` in `config.toml` after validating real throughput.
