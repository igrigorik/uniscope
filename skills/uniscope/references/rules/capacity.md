# Capacity & Interference Rules

Wi-Fi is an unshielded, half-duplex shared medium where every radio on overlapping spectrum—yours, your neighbor's, and non-Wi-Fi transmitters alike—competes for the same finite airtime budget. These five rules separate harmless spectral coexistence from corroborated medium contention while keeping controller averaging blind spots and physical receiver asymmetries explicit.

Back to [Rule Index](README.md) · Related: [commands](../commands.md) · [config](../config.md) · [symptoms](../symptoms.md)

## `capacity.own_site_channel_overlap`

**Two of your own access points on overlapping spectrum do not double capacity—whenever they hear each other, they take turns on one shared wire.**

### What's going on

Wi-Fi arbitrates the airwaves with CSMA/CA (Carrier Sense Multiple Access with Collision Avoidance): listen before you speak. Through CCA (Clear Channel Assessment), a radio defers whenever it decodes a Wi-Fi preamble down to roughly -82 dBm, turning audible same-channel APs into CCI (Co-Channel Interference) peers sharing a single airtime queue. Partially overlapping channels or misaligned bonded widths create ACI (Adjacent-Channel Interference), where frames fail preamble decode and collide as raw noise above roughly -62 dBm energy detect instead of waiting their turn.

### What `uniscope` checks

In `stat_device`, `uniscope` resolves each radio's operating `band`, `channel`, `width_mhz`, and `extchannel` into an MHz range and checks pairs across distinct APs for spectral overlap. Wireless mesh parent–child pairs (`uplink_type == "wireless"` matching `uplink_ap_mac` on 5 or 6 GHz, or matching `uplink_channel`) are excluded because mesh backhaul shares a channel by necessity. Uncorroborated overlap emits `Info` (`Medium` confidence), upgrading to `Warn` (`Medium` confidence) only when both radios report undocumented trailing-average `airtime_not_self >= thresholds.airtime_not_self_pct` (default `40.0%`) or `tx_retries_pct >= thresholds.ap_retry_pct` (default `10.0%`). Unresolved radio spans emit per-radio `INDET`; fewer than 2 resolved APs emits site-level `INDET`.

### Best practice & how to reason about it

Assign non-overlapping channels (`1, 6, 11` at 20 MHz on 2.4 GHz; distinct 20/40/80 MHz blocks on 5 and 6 GHz) before widening bandwidth. Leave uncorroborated `Info` pairs alone when physical attenuation isolates them below -82 dBm, or on 2.4 GHz with more than 3 APs where pigeonhole reuse of `{1, 6, 11}` is mathematically unavoidable—separate same-channel APs physically, lower 2.4 GHz TX power, and record the intentional layout with `[[context]]` in `config.toml`.

```sh
uniscope check
uniscope inspect neighbors --device "Office AP"
```

## `capacity.neighbor_cci_strong`

**A booming neighbor SSID in a scan table looks threatening, yet an idle network next door consumes almost zero airtime.**

### What's going on

External networks on overlapping frequencies form an OBSS (Overlapping Basic Service Set). Because CSMA/CA requires every station to listen before speaking, your AP defers via CCA whenever a neighboring Wi-Fi preamble arrives at roughly -82 dBm or stronger; by -72 dBm (10 dB above CCA preamble detect), mutual deferral is routine. However, passive scans only measure beacon signal strength—roughly ten short management frames per second (under 1% airtime), not sustained traffic load—and RF neighborhoods vary sharply from one AP mounting point to another.

### What `uniscope` checks

`uniscope` joins `stat_rogueap` sightings to `stat_device` strictly by hearing AP vantage (`neighbor.ap_mac == device.mac`) on the radio's `band` or `center_freq_mhz`. It selects active overlapping sightings with `signal >= thresholds.neighbor_cci_dbm` (default `-72.0 dBm`), `last_seen` within `300 s` of snapshot `collected_at_ms` (or unknown freshness when a clock is absent or skewed by more than `5 s`; sightings with `last_seen` older than `300 s` are excluded from active overlap, ignoring vendor `age` which stays frozen in `0..=29 s` at `report_time` — Measured), and an occupied `(channel, width_mhz)` span overlapping the radio. Candidate alternative channels are evaluated against all placed strong sightings in the scan so roughly hourly off-channel background sweeps (Measured median ~58 min) are not discarded as stale. Findings default to `Info` (`Medium` confidence) and upgrade to `Warn` only when that same radio also reports `airtime_not_self >= 40.0%` or `tx_retries_pct >= 10.0%` (configurable). Absent or zero-row `stat_rogueap`, missing `stat_device`, zero band sightings, or uncomparable strong or stale sightings emit `INDET`.

### Best practice & how to reason about it

When `Warn` fires on a wired AP, move that radio to one of the candidate channels reported with zero strong sightings from its vantage—keeping in mind passive scans are not full spectrum surveys—or narrow 80/160 MHz widths in multi-tenant buildings (on a wireless mesh child's backhaul radio, move the *upstream mesh parent* radio that sets its channel instead, since the child must follow its parent). Leave uncorroborated `Info` findings alone when airtime and retries remain low, or when urban apartment density places neighbors above -72 dBm across every channel; raise `neighbor_cci_dbm` in `[thresholds]` or document the environment in `[[context]]`.

```sh
uniscope inspect neighbors --device "Office AP"
```

```toml
[thresholds]
neighbor_cci_dbm = -65.0
```

## `capacity.ap_retry_share`

**Elevated AP transmit retries prove frames are dying in flight, not why—cell-edge range, hidden nodes, and microwave ovens increment the exact same counter.**

### What's going on

Every unicast 802.11 frame demands an immediate hardware ACK; when none arrives, CSMA/CA doubles its contention window and retransmits, spending airtime twice and inflating tail latency. Because controller hourly retry counters aggregate downlink transmissions across an entire AP, the measurement is strictly AP-vantage and transmit-side. On its own, it cannot distinguish a single sticky client at low SNR, co-channel OBSS collisions, hidden nodes, legacy-rate protection overhead, or non-Wi-Fi RF energy that slips beneath CCA's -62 dBm energy-detect floor.

### What `uniscope` checks

Across clocked snapshots, `uniscope` builds the `ap.tx_retry_pct` series from `report_hourly_ap` (`tx_retries` over fractional, controller-interpolated `wifi_tx_attempts` with an undeclared base), using `collected_at_ms` to exclude unsettled in-progress hourly buckets. Requiring at least `3` settled buckets per AP, it evaluates the median—chosen over the mean so a few mis-apportioned buckets cannot skew the series—and emits `Warn` (`Medium` confidence) when `median > thresholds.ap_retry_pct` (default `10.0%`). If `3` or more consecutive snapshots return `0` rows from `report_hourly_ap` while `stat_device` shows active APs (measured on UniFi Network 11.x), `uniscope` annotates the dead hourly surface. Unclocked logs, absent or empty `report_hourly_ap`, or fewer than `3` settled buckets emit `INDET`.

### Best practice & how to reason about it

Treat `Warn` as a cue to isolate the mechanism before changing RF settings: inspect per-client retry telemetry in `stat_sta` to check whether one distant or sleeping device dominates, and compare `uniscope series` with `uniscope diff` over a subsequent window to separate transient RF weather from sustained capacity loss. Do not retune a site from a single snapshot's historical median, or when power-saving IoT wakeups sit modestly above `10%`—adjust `ap_retry_pct` in `[thresholds]` or document expected behavior in `[[context]]`.

```sh
uniscope series --metric ap.tx_retry_pct --subject aa:bb:cc:dd:ee:01
uniscope diff
```

## `capacity.radio_tx_retry_sustained`

**When UniFi 11.x stops populating hourly retry tables, live per-radio counters stay alive—at the cost of an undocumented averaging horizon.**

### What's going on

While AP-wide hourly rollups pool bands together and go blank on UniFi Network 11.x controllers where `report_hourly_ap` returns empty arrays, `stat_device` continuously reports `tx_retries_pct` separately for each 2.4, 5, and 6 GHz radio. Under CSMA/CA, each retry still signals an unacknowledged downlink transmission—whether caused by OBSS contention, hidden nodes, non-Wi-Fi interference, or a weak client—but Ubiquiti leaves the `radio_table_stats` trailing-average window undocumented, making any single reading unsuitable as a standalone verdict.

### What `uniscope` checks

Across at least `6` clocked `stat_device` snapshots (`collected_at_ms` present), `uniscope` groups `radio_table_stats[].tx_retries_pct` by `(device.mac, radio_key)`, drops conflicting co-temporal observations as unorderable, and never coalesces missing fields to `0`. When a radio accumulates at least `6` usable samples and its exact median meets or exceeds `thresholds.ap_retry_pct` (default `10.0%`), `uniscope` emits `Info` (`Low` confidence) alongside the observed `min..max` range. Severity is strictly capped at `Info`/`Low` so an undocumented trailing window serves only as longitudinal corroboration. Fewer than `6` clocked snapshots, zero identifiable radios, fewer than `6` usable samples, or sub-threshold medians accompanied by co-temporal conflicts emit `INDET`.

### Best practice & how to reason about it

Use this rule to pinpoint which band (`ng`, `na`, or `6e`) carries the retry load—especially on UniFi Network 11.x when `capacity.ap_retry_share` emits `INDET`—then corroborate against `stat_sta` per-client retries and overlap or neighbor findings on that same radio. Never re-channel a radio or alter power solely on an `Info`/`Low` retry median when client throughput is healthy or one edge client explains the counter; raise `ap_retry_pct` in `[thresholds]` or record noisy IoT bands in `[[context]]`.

```toml
[thresholds]
ap_retry_pct = 15.0
```

## `capacity.airtime_not_self_sustained`

**Quiet non-self airtime does not guarantee clean spectrum—Wi-Fi carrier sense is 20 dB deafer to non-Wi-Fi interferers than to neighboring Wi-Fi frames.**

### What's going on

Subtracting a radio's own receive and transmit utilization from total channel utilization (`cu_total - cu_self_rx - cu_self_tx`) isolates medium occupancy driven by sibling co-channel APs, external OBSS neighbors, and high-duty-cycle non-Wi-Fi emitters. Two physical traps govern CSMA/CA here: 802.11 CCA senses Wi-Fi preambles down to roughly -82 dBm but triggers energy detect on non-Wi-Fi energy (Zigbee, analog video, microwave leakage) only above roughly -62 dBm—a 100x power blind spot that turns moderate non-Wi-Fi interference into TX retries rather than reported airtime—and wireless mesh backhaul counts inside both parent and child `cu_self_*`.

### What `uniscope` checks

Across at least `6` clocked `stat_device` snapshots, `uniscope` partitions `radio_table_stats` by `(device.mac, radio_key, channel, width_mhz)` so channel or width changes never pool distinct RF vantages into one median. Missing `cu_*` fields are never coalesced to `0`, negative `cu_total - cu_self_rx - cu_self_tx` residuals are excluded rather than clamped, and same-snapshot co-channel sibling `cu_self_*` sums are decomposed as an upper bound (warning when wireless mesh siblings would double-count backhaul). With at least `6` usable samples and exact `median >= thresholds.airtime_not_self_pct` (default `40.0%`), it emits `Info` (`Low` confidence), capped because `cu_*` uses an undocumented trailing average and is arithmetically coupled to `cu_total`. Fewer than `6` clocked snapshots, zero radios, fewer than `6` usable vantage samples, or sub-threshold medians with co-temporal conflicts emit `INDET`.

### Best practice & how to reason about it

Compare `airtime_not_self` against a sibling AP on a different channel in the same band, or collect snapshots during an off-peak quiet window to separate human OBSS traffic peaks from continuous non-Wi-Fi duty cycles, pairing with `capacity.own_site_channel_overlap` or `capacity.neighbor_cci_strong` for corroborated `Warn` findings. Do not treat `Info`/`Low` non-self airtime in isolation as an incident or subtract sibling `cu_self_*` literally on wireless mesh channels; adjust `airtime_not_self_pct` in `[thresholds]` or document expected mesh and multi-tenant baselines in `[[context]]`.

```toml
[thresholds]
airtime_not_self_pct = 50.0
```
