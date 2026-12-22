# Governance & WLAN Rules

Before blaming RF interference or client firmware, verify who actually controls your radios and what the access points are putting on the air. Channel pins, channel widths, transmit power balance, WLAN protocol guards, and collector coverage set the physical boundary conditions of every cell — and misconfigured governance manufactures the exact symptoms operators mistake for bad spectrum.

Back to [Rule Index](README.md) · Related: [commands](../commands.md) · [config](../config.md) · [symptoms](../symptoms.md)

## `governance.channel_auto`

**Why `"auto"` channel selection means someone else — an optimizer or a mesh parent — holds the pen on your spectrum plan.**

### What's going on

In UniFi's controller telemetry, a radio's channel setting is either a number (pinned by an operator) or the literal string `"auto"` (never pinned — Measured). When a radio stays on `"auto"`, the controller's nightly channel optimizer is free to move it without asking, shifting your co-channel layout underneath connected clients and invalidating yesterday's troubleshooting baseline. One structural exception exists: a wirelessly meshed child access point must follow its parent AP's backhaul channel to stay linked, so `"auto"` on that backhaul radio is required rather than neglect.

### What `uniscope` checks

For each radio in `stat_device`, `uniscope` inspects `radio_table[].channel` alongside `radio_table_stats[].channel`:
- If `radio_table[].channel` is `"auto"`, it reports **`INFO`** (`High` confidence) with the operating channel attached when reported.
- When `uplink.type == "wireless"` and the operating channel matches `uplink.channel` (observed on live UniFi controllers), the finding explicitly notes that `"auto"` is expected mesh-follow behavior and that pinning the radio would break or re-parent the wireless backhaul.
- If `radio_table` config is absent, lacks `channel`, or holds an unrecognized non-numeric value, the rule emits **`INDET`** rather than guessing whether the radio is pinned.

### Best practice & how to reason about it

- **Pin wired APs deliberately:** On multi-AP wired deployments, assign explicit non-overlapping channels so cells stay predictable across reboots and nightly optimizer runs.
- **Leave wireless mesh backhauls on `"auto"`:** Never pin a mesh child's uplink radio; pin the wired parent AP instead and let the child follow it.
- **How to decide on *your* network:** Check which radios report `"auto"` and whether any rely on wireless uplinks before recording a `predict` and locking in a channel plan, or mark intentional `"auto"` radios as `accepted = true` under `[[context]]` in `config.toml`.

```sh
uniscope inspect radios
```

## `governance.channel_not_in_effect`

**Why a pinned channel that disagrees with the live operating channel points to radar eviction, mesh-follow, or an unlogged move.**

### What's going on

Pinning a channel expresses intent, not physical reality. On 5 GHz **DFS** (Dynamic Frequency Selection — shared spectrum where Wi-Fi must yield to weather, military, and aviation radar), detecting radar pulses forces the access point to broadcast an 802.11h Channel Switch Announcement, vacate within seconds, and stay off that channel for a mandatory **30-minute non-occupancy period** (IEEE 802.11h / ETSI / FCC). Because UniFi firmware typically waits for a nightly schedule to return toward the configured channel (firmware crontab), a single radar hit leaves the AP displaced for hours. Wirelessly meshed APs can also ignore a local pin because their backhaul radio must match the parent AP's channel.

### What `uniscope` checks

For each pinned radio (`radio_table[].channel` is a number) in `stat_device`, `uniscope` compares configured channel against operating `radio_table_stats[].channel`:
- When `operating != configured`, it reports **`WARN`** — at **`Medium`** confidence when `uplink.type == "wireless"` (since parent-channel follow is a live structural explanation) and **`High`** confidence on wired APs.
- During `uniscope check`, the engine also inspects recent transitions in `events/all` (`AP_CHANGED_CHANNELS` and radar detections) to corroborate whether a logged DFS radar hit or channel-change event explains the snapshot delta, while keeping the snapshot diff primary if the event log was silent.
- Radios set to `"auto"` stay quiet here (`governance.channel_auto` covers them); missing or unrecognized config or telemetry fields emit **`INDET`**.

### Best practice & how to reason about it

- **Corroborate before moving pins:** Check radar corroboration via `uniscope check` (which automatically attaches recent radar/channel events to `governance.channel_not_in_effect` and runs `governance.dfs_radar_recurring`; note `diff` only fires when `radio_table[].channel` itself changed, whereas radar displaces the operating channel without changing config). Repeated radar hits on a DFS channel near an airport or weather Doppler station warrant moving your pin to UNII-1 (`36–48`) or UNII-3 (`149–165`).
- **Wait out isolated transients:** A one-off DFS displacement normally self-heals on firmware's nightly reset without manual intervention.

```sh
uniscope check
uniscope inspect radios
```

## `governance.width_not_in_effect`

**Why a radio configured for wide channels quietly drops to a narrower bandwidth on the air.**

### What's going on

Channel width (`HT20`/`HT40` from 802.11n High Throughput on 2.4 GHz, and `20`/`40`/`80`/`160 MHz` on 5 and 6 GHz) trades peak single-client throughput against spectrum footprint and noise floor (every doubling of width adds **3 dB** of thermal noise). Even when you configure a wide channel, protocol and regulatory rules can narrow it at runtime: on 2.4 GHz, 802.11n Overlapping Basic Service Set (OBSS) coexistence forces `HT40` down to `HT20` when neighboring networks are heard; on 5 and 6 GHz, **DFS** radar, band-edge channel rules, or 6 GHz Automated Frequency Coordination (AFC) / Low Power Indoor (LPI) limits can step width down; and wireless mesh children may adopt their parent's width.

### What `uniscope` checks

For each radio in `stat_device`, `uniscope` compares configured width (`radio_table[].ht`) against operating width (`radio_table_stats[].bw`):
- When `operating != configured` and both values are non-zero, it reports **`WARN`** (`Medium` confidence when `uplink.type == "wireless"`, `High` confidence otherwise) and lists the undistinguished fallback explanations (`operating < configured` vs `operating > configured`).
- If `ht` or `bw` is missing, or either reports `0 MHz` — a sentinel seen on disabled radios or during **CAC** (Channel Availability Check, the 1-to-10-minute silent radar listen before transmitting on a DFS channel) — it emits **`INDET`** instead of a false mismatch.

### Best practice & how to reason about it

- **Match config to reality on 2.4 GHz:** If 2.4 GHz fell back from `40 MHz` to `20 MHz`, leave it at `20 MHz` in the controller so configuration matches clean RF practice.
- **Check channel-edge and DFS pairing on 5 GHz:** Verify your primary channel supports your target width (for example, channel `165` stands alone as a `20 MHz` channel in many regulatory domains) and re-check `bw` on the next snapshot.

```sh
uniscope inspect radios
```

## `governance.tx_power_auto_or_max`

**Why leaving multi-AP transmit power on `"auto"` or maximum lets access points shout farther than phones can whisper back.**

### What's going on

Wi-Fi is a two-way conversation with unequal speakers. An access point on UniFi's `"auto"` transmit power mode defaults to maximum hardware or regulatory power — often **23–26 dBm** conducted (and higher in **EIRP**, Effective Isotropic Radiated Power, which adds antenna gain) — rather than dynamically shrinking cells (Measured / Sourced: community & controller telemetry). Meanwhile, battery-powered phones and laptops transmit back at roughly **12–15 dBm** (Reasoned: typical mobile client radio limits). On a multi-AP site, full-power APs create a severe link-budget asymmetry: clients hear distant AP beacons loudly, refuse to roam to a closer AP, and suffer uplink retries because their weak return frames barely reach the distant radio.

### What `uniscope` checks

Across snapshots in `stat_device`, `uniscope` first counts distinct APs with radios:
- On single-AP sites (`< 2` APs), the rule marks itself evaluated and stays silent because maximum coverage from a solo AP is usually deliberate.
- On multi-AP sites (`>= 2` APs), it emits **`INFO`** (`High` confidence) for any radio where `radio_table[].tx_power_mode == "auto"` or operating `radio_table_stats[].tx_power >= radio_table[].max_txpower`.
- If `stat_device` holds zero AP radios, or a radio lacks both `tx_power_mode` and the `(tx_power, max_txpower)` pair, it reports **`INDET`**.

### Best practice & how to reason about it

- **Size cells to mobile clients, not AP amplifiers:** Set explicit custom TX power (`12–14 dBm` EIRP on 2.4 GHz, `18–21 dBm` EIRP on 5 GHz as indoor starting points) so downlink beacon range matches client uplink reach.
- **When full power is valid:** Widely spaced outdoor APs or thick masonry buildings with minimal overlap may legitimately need maximum power; confirm via client signal distribution and mark intentional cases in `config.toml`.

```sh
uniscope inspect radios
uniscope inspect clients
```

## `governance.tx_power_band_imbalance`

**Why setting 2.4 GHz and 5 GHz to the same transmit power quietly pushes your devices onto the slower band.**

### What's going on

If you set both radios on a dual-band access point to `20 dBm` — or leave both on `"auto"`, which on UniFi defaults to maximum power — it looks like you have given 2.4 GHz and 5 GHz equal footing. Physically, you have made your 2.4 GHz cell roughly **twice the radius** of your 5 GHz cell.

Two properties of 802.11 conspire here:

1. **Lower frequencies travel farther and penetrate walls better.** Even in open air, a 5 GHz wave loses **6.5 to 7.7 dB** more power over the same distance than a 2.4 GHz wave (a direct consequence of the Friis transmission equation, where path loss scales with frequency squared). Put two interior drywall walls in between and that gap grows to **9–12 dB** — meaning the 5 GHz signal arriving at your laptop is **8× to 16× weaker** in power than 2.4 GHz.
2. **The client, not the access point, decides which band to join.** When one Wi-Fi network name (SSID) spans both bands, your phone or laptop listens to beacons from both radios and chooses for itself. Most modern clients apply a modest preference for 5 GHz, but when 2.4 GHz arrives 10 dB louder, the client plays it safe and parks on 2.4 GHz — the congested band with only three non-overlapping 20 MHz channels (`1`, `6`, and `11`).

| AP Setting | 2.4 GHz EIRP | 5 GHz EIRP | Client hears (2.4 GHz) | Client hears (5 GHz) | What the client does |
|---|---:|---:|---:|---:|---|
| **"Equal" power** | 20 dBm | 20 dBm | **−58 dBm** | −68 dBm | Sees 2.4 GHz 10 dB louder; clings to 2.4 GHz |
| **Balanced (+7 dB)** | 13 dBm | 20 dBm | −65 dBm | **−68 dBm** | Comparable signal; prefers wider, cleaner 5 GHz |

*(Remember: dBm is logarithmic — every 3 dB is a 2× change in power, and every 6 dB roughly doubles or halves open-air range.)*

### What `uniscope` checks

For each dual-band AP in the newest snapshot (`stat_device`), `uniscope` compares 5 GHz (`na`) and 2.4 GHz (`ng`) transmit power:
- When both bands report antenna gain, it compares **EIRP** (`tx_power + antenna_gain` — the actual radiated power leaving the antenna). If either band omits antenna gain, it falls back to conducted `tx_power` and states that fallback in `evidence:`.
- If `(5 GHz − 2.4 GHz)` is below **`6.0 dB`** (`thresholds.band_power_delta_db`), it reports **`WARN`** on multi-AP sites (where oversized 2.4 GHz cells also overlap your other APs) and **`INFO`** on single-AP sites.
- If no AP carries comparable 2.4 GHz and 5 GHz `tx_power` readings, the rule reports **`INDET`** rather than assuming the bands are balanced.

### Best practice & how to reason about it

- **Practical starting point (multi-AP indoor sites):** Aim for **5 GHz to sit 6–7 dB above 2.4 GHz** in EIRP — for example, **`12–14 dBm` EIRP on 2.4 GHz** and **`19–21 dBm` EIRP on 5 GHz** (subtracting your AP's antenna gain when setting conducted TX power in the console). In dense 3+ AP homes where 2.4 GHz still overlaps everywhere even at low power, disabling 2.4 GHz on one interior AP is often cleaner than whispering at minimum power.
- **When *not* to follow the rule of thumb:** Lowering 2.4 GHz power shrinks its reach. Keep 2.4 GHz higher when distant 2.4 GHz-only IoT devices (garage openers, smart plugs, outdoor cameras) sit at the far edge of a single AP's footprint, or when regulatory limits cap 5 GHz EIRP (such as indoor UNII-1 channels) so you cannot raise 5 GHz further.
- **How to decide on *your* network:** Inspect client band placement before changing anything; if dual-band phones and laptops near the AP sit on `ng`, record a `predict`, widen the band delta to `>= 6 dB`, and verify; if only IoT gear uses `ng`, record your intent via `[[context]]` (`accepted = true`) or lower `thresholds.band_power_delta_db` in `config.toml`.

```sh
uniscope inspect radios
uniscope inspect clients --device "Office AP"
```

## `governance.band_2g_overlap_risk`

**Why wide channels or in-between channel numbers on 2.4 GHz turn polite contention into destructive collisions.**

### What's going on

Numbered channels on 2.4 GHz are a historical trap: channel centers sit just **5 MHz** apart, while a single 802.11 `HT20` (20 MHz High Throughput) carrier spans **20 MHz** (IEEE 802.11). In the standard 2.4 GHz band, only channels **`1`, `6`, and `11`** do not overlap. Two APs sharing channel `6` hear each other's 802.11 preambles and politely take turns (co-channel contention), whereas an AP on channel `3` or `4` partially overlaps both `1` and `6` — corrupting frames mid-air as unrecoverable RF noise without clean preamble deferral. Running `HT40` (`40 MHz`) is worse, consuming two of the three clean channels at once.

### What `uniscope` checks

For each 2.4 GHz (`ng`) radio in `stat_device`, `uniscope` evaluates live operating telemetry (`radio_table_stats[].channel` and `radio_table_stats[].bw`) rather than configured intent:
- It emits **`INFO`** (`High` confidence) when `bw > 20 MHz` or `channel` sits outside `{1, 6, 11}`, noting competing explanations it cannot separate alone (an intentional EU/ETSI `1/5/9/13` 20 MHz plan, an isolated rural single-AP `40 MHz` setup, or `"auto"` channel drift).
- Sharing `1`, `6`, or `11` across multiple APs at `20 MHz` is **not** flagged here (inevitable on 4+ AP sites by the pigeonhole principle).
- Missing `radio_table_stats` fields or `0` channel/width sentinels (disabled radio or **CAC** state) produce **`INDET`**.

### Best practice & how to reason about it

- **Stick to `{1, 6, 11}` at `20 MHz`:** In almost every multi-AP or residential neighborhood environment, `HT20` on `1`, `6`, or `11` delivers lower retry rates and higher real throughput than `HT40`.
- **Regional and isolated exceptions:** If you intentionally run a coordinated European `1/5/9/13` plan with zero `1/6/11` neighbors, record `accepted = true` in `config.toml`.

```sh
uniscope inspect radios
```

## `governance.min_rssi_active`

**Why kicking weak clients from the access point side often triggers disconnect loops instead of clean roams.**

### What's going on

In 802.11, roaming is always the client's decision, guided by **downlink** beacons it hears from surrounding APs. UniFi's Minimum RSSI (Received Signal Strength Indicator) tries to force that hand from the wrong end of the link: when the **uplink** signal received at the AP drops below a configured dBm threshold, the AP forcibly drops the client with an `802.11` deauthentication / disassociation kick (Measured / Sourced: UniFi minimum RSSI behavior). Because mobile devices transmit weaker signals than APs, a kicked phone can still hear that exact same AP at a comfortable `−67 dBm` downlink and immediately re-associate to it — creating a disruptive kick-loop whenever no stronger neighboring cell overlaps.

### What `uniscope` checks

For each radio in `stat_device`, `uniscope` inspects both `radio_table[].min_rssi_enabled` and `radio_table[].min_rssi`:
- When `min_rssi_enabled == false`, the rule stays quiet even if `min_rssi` still holds leftover numeric residue from an older configuration.
- When `min_rssi_enabled == true` with a finite negative dBm value, it emits **`INFO`** (`High` confidence) as a standing configuration fact highlighting uplink/downlink asymmetry.
- If `min_rssi_enabled` is missing, `min_rssi` is absent while enabled, or `min_rssi >= 0` (refusing to mislabel legacy positive SNR-dB values as negative dBm), it emits **`INDET`**.

### Best practice & how to reason about it

- **Fix cell sizing before reaching for kicks:** Tune 2.4/5 GHz EIRP (`governance.tx_power_band_imbalance`) and enable advisory 802.11k/v roaming assistance before using hard `802.11` disassociation kicks; reserve Minimum RSSI for dense, tightly overlapping stadium or auditorium cells.
- **Audit for kick-loops:** `uniscope check --since 24h --rule "roaming.*"` can surface cross-AP ping-pong leads, while same-AP disconnect/rejoin loops require checking per-client disconnect/reassociation events in the UniFi Console (or syncing client history with `uniscope collect --client-events aa:bb:cc:dd:ee:01`); confirm same-AP kick-loops before disabling Minimum RSSI inside a `predict` experiment.

```sh
uniscope inspect radios
uniscope check --since 24h --rule "roaming.*"
```

## `governance.wlan_roaming_assistant_active`

**SSID-wide RSSI kick thresholds force client disconnects from the AP's uplink vantage, risking disconnect loops whenever no stronger neighbor exists.**

### What's going on

In IEEE 802.11, roaming is always the client station's decision. Access points only measure *uplink* Received Signal Strength Indicator (`RSSI`) from frames transmitted by a low-power mobile radio, which routinely reads several dB weaker than the *downlink* AP beacon the client actually hears. UniFi's Roaming Assistant attempts to nudge sticky clients off weak associations by sending 802.11v BSS Transition Management (`BTM`, an advisory neighbor-roam hint — Sourced: IEEE 802.11v) frames or forced 802.11 deauthentication kicks once uplink RSSI crosses a floor. Unlike per-radio `min_rssi_enabled` (`governance.min_rssi_active`), Roaming Assistant is configured on the WLAN object itself, enforcing that kick floor across every AP broadcasting the SSID simultaneously and compounding any per-radio floor. At coverage edges or outdoor boundaries where no stronger AP exists, forced kicks trap clients in repeated disconnect and reassociation loops.

### What `uniscope` checks

`uniscope` inspects `rest_wlanconf` in the newest snapshot. It emits `INDET` when `rest_wlanconf` is absent, when any SSID omits the `enabled` field (skipping unknown rows rather than assuming enabled), or when zero SSIDs report `enabled = true`. Across every enabled SSID, it checks `roaming_assistant_ng_enabled` (2.4 GHz), `roaming_assistant_na_enabled` (5 GHz), and `roaming_assistant_6e_enabled` (6 GHz), emitting an `Info` (`High` confidence) finding on `wlan:<ssid>` for each active band alongside its configured `roaming_assistant_<band>_rssi` threshold (`unset` if absent). (On UniFi Network 11.x, the Console UI labels this SSID setting **`Roaming Assistance -> Handoff Suggestions (802.11v)`**, separate from passive **`Behavior Controls -> BSS Transition`** — Measured on Network 11.1.61.)

### Best practice & how to reason about it

Treat Roaming Assistant as a blunt instrument to verify rather than leave enabled by default. To falsify whether it is helping, disable `roaming_assistant_<band>_enabled` on the SSID and compare client disconnect and ping-pong transition rates in `events/all`; if edge clients stay stably associated without elevated retry rates, the SSID-wide kick threshold was unnecessary or overly aggressive. Prefer physical cell overlap, balanced band transmit power, and unforced 802.11k/v neighbor hints over RSSI kicks.

## `governance.wlan_protocol_hygiene`

**Broadcast management overhead, legacy bitrates, aggressive wake timers, incomplete roaming aids, and strict frame-protection modes each carry protocol-level trade-offs visible in WLAN configuration.**

### What's going on

Five IEEE 802.11 protocol mechanisms govern baseline airtime efficiency, client battery life, roam latency, and association compatibility on every broadcast SSID:

- **Beacon airtime tax:** Every active broadcast SSID transmits an 802.11 management beacon every 102.4 ms (100 TU) at the band's lowest basic modulation rate on every AP serving it; stacking four or more SSIDs on one band consumes fixed airtime before any user payload moves (IEEE 802.11 beacon overhead calculations).
- **2.4 GHz legacy 802.11b rates:** Leaving 1–5.5 Mbps CCK/DSSS rates enabled below 6 Mbps OFDM (`6000` kbps) forces beacons and broadcasts onto 1 Mbps modulation, stretching management frame duration and widening sticky 2.4 GHz cells (IEEE 802.11 clauses 16–17).
- **DTIM wake cadence:** The Delivery Traffic Indication Message (`DTIM`) interval sets how many beacons elapse before buffered multicast/broadcast frames transmit; `DTIM = 1` wakes power-saving phones and IoT radios every 102.4 ms instead of every 307.2 ms at `DTIM = 3`, trading battery life for lower multicast latency (IEEE 802.11 power-save; enterprise Wi-Fi guidance).
- **802.11r without 802.11k:** 802.11r Fast BSS Transition (`FT`) shortens key handshakes during a roam, while 802.11k Radio Resource Management (`RRM`) supplies AP-curated neighbor channel reports; enabling 802.11r without 802.11k leaves clients fast at handshaking only after slow, blind channel scans (IEEE 802.11k/r).
- **WPA2/WPA3 and PMF (`802.11w`) posture:** Protected Management Frames (`PMF`, IEEE 802.11w) authenticate deauthentication and action frames against spoofing; mandatory in WPA3, requiring PMF on a WPA2-only SSID rejects legacy WPA2 clients that lack 802.11w support (IEEE 802.11w).

### What `uniscope` checks

Over enabled SSIDs (`enabled = true`) in `rest_wlanconf` (emitting `INDET` if `rest_wlanconf` is missing, `enabled` is absent, or zero enabled SSIDs exist), `uniscope` emits `Info` (`High` confidence) findings for five conditions: `ssid_count_bloat` (`>= 4` enabled SSIDs on `2g`, `5g`, or `6g` via `wlan_bands` or `wlan_band`); `legacy_80211b_rates` (`2g` SSID with `minrate_ng_enabled = false` or `minrate_ng_data_rate_kbps < 6000`); `dtim_1` (`dtim_ng = 1` on `2g` or `dtim_na = 1` on `5g`); `80211r_without_80211k` (`fast_roaming_enabled = true` with `rrm_enabled = false`); and `pmf_required_wpa2_only` (`pmf_mode = "required"`, `wpa_mode = "wpa2"`, `wpa3_support = false`).

### Best practice & how to reason about it

Keep active VAPs below 4 per physical radio via VLAN/PPSK consolidation or `ap_group_ids` scoping, and confirm reduced self-TX airtime. Check `stat_sta` for `radio_proto == "b"` stations before raising 2.4 GHz minimum rates to `>= 6000` kbps. Use `DTIM = 3` unless low-latency multicast workloads require `1`, pair `rrm_enabled = true` with 802.11r where your actuator exposes it (note that the UniFi Network 11.1.61 Console UI exposes no standalone `802.11k` checkbox even when `rrm_enabled = false` in `rest_wlanconf` — Measured), and never weaken `pmf_mode = "required"` unless `events/all` or `vap_table.reasons_bar_chart` shows actual 802.11w association failures.

## `governance.optimizer_state`

**Scheduled autonomous channel optimization mutates the RF plan behind your back, and its undocumented two-boolean gate can flip across controller migrations without human action.**

### What's going on

Diagnostic discipline requires holding channel and width assignments steady while observing whether a change worked. UniFi controllers store a scheduled channel optimizer (`radio_ai`) governed by a cron schedule (`cron_expr`), target bands (`optimize`), target radios (`radios`), and two separate booleans: `enabled` and `auto_enabled`. Two live controller observations shape how this setting must be interpreted: first, `radio_ai.enabled` flipped from `true` to `false` during a controller software migration with no human actor involved (observed on live UniFi controllers); second, the only recorded observation of `enabled = true` alongside `auto_enabled = false` produced zero channel changes across six days (observed on live UniFi controllers). Because the remaining cells of that 2×2 boolean matrix have not been observed, which boolean actually gates execution remains undetermined.

### What `uniscope` checks

`uniscope` projects `enabled`, `auto_enabled`, `cron_expr`, `optimize`, and `radios` from `radio_ai` in `get_setting`, rendering absent lists as `unset` rather than `[]`. When both booleans are absent, it emits `INDET` on `radio_ai`. Otherwise, it reports the standing policy in *every* state at `Medium` confidence—emitting `Warn` if either `enabled` or `auto_enabled` reads `true`, and `Info` when neither reads `true`—so silent controller-initiated flips remain visible across snapshot diffs.

### Best practice & how to reason about it

Keep both `enabled` and `auto_enabled` set to `false` whenever you maintain a manual channel plan or evaluate an open `predict` experiment. Because controllers can mutate `radio_ai` silently during upgrades, review snapshot diffs after firmware or controller updates. To falsify and isolate which boolean gates execution on your controller build, set exactly one boolean `true`, let `cron_expr` fire, and check snapshot diffs for channel movement across the bands named in `radio_ai.optimize`.

## `governance.firmware_skew`

**Identical AP hardware running mixed firmware versions at the same site can exhibit divergent roaming, rate-control, and DFS behavior—or reflect a deliberate canary rollout.**

### What's going on

An access point's firmware and radio driver control low-level 802.11 behavior: modulation and coding scheme (`MCS`) rate adaptation, airtime scheduler weights, 802.11k/v neighbor report generation, and baseband radar pulse classification. Different AP models run separate chipset SDKs and firmware numbering, so cross-model version differences are expected. However, when multiple APs of the *exact same* hardware model run different firmware builds inside one site, per-AP differences in retry rates, client stickiness, or DFS vacates may come from firmware divergence rather than local RF propagation or cabling. Conversely, operators deliberately run mixed versions temporarily when soaking a canary build on one AP before fleet rollout.

### What `uniscope` checks

`uniscope` inspects `stat_device` in the newest snapshot, collecting devices that carry both non-empty `model` and non-empty `version` strings. It emits `INDET` if `stat_device` is absent or if zero devices carry both fields. Devices are grouped by exact `model`; whenever a single `model` has `>= 2` devices running `>= 2` distinct `version` strings, `uniscope` emits an `Info` (`High` confidence) finding on `firmware:<model>` listing each version and its sorted devices (for example, `aa:bb:cc:dd:ee:01`).

### Best practice & how to reason about it

Ask whether the firmware split on that hardware model is an intentional canary soak with an explicit end date. If it is unintentional drift from an interrupted upgrade or a newly adopted spare AP, align all units of that `model` onto a single firmware version, verify `stat_device` reports one uniform `version` in the next snapshot, and check whether previously AP-specific roaming or retry anomalies disappear.

## `governance.dfs_radar_recurring`

**Repeated radar detections on a 5 GHz DFS channel trigger mandatory 30-minute channel vacates, disrupting clients whether caused by real radar or firmware false positives.**

### What's going on

In the 5 GHz UNII-2A and UNII-2C Dynamic Frequency Selection (`DFS`, channels 52–144) sub-bands, Wi-Fi operates as a license-exempt secondary user required to yield immediately to weather, military, and aviation radar (FCC Part 15.407 / ETSI EN 301 893). When an AP detects pulses matching radar signatures, it broadcasts an 802.11h Channel Switch Announcement (`CSA`), evacuates clients to another channel, and locks the vacated frequency into a mandatory 30-minute non-occupancy period—followed by a 60-second silent Channel Availability Check (`CAC`, or up to 10 minutes on ETSI weather-radar channels) before transmitting again. Because controller events are vendor testimony rather than RF spectrum captures, recurring hits cannot distinguish a real nearby emitter such as Terminal Doppler Weather Radar (`TDWR`) from baseband false positives triggered by impulse noise or adjacent-channel interference.

### What `uniscope` checks

`uniscope` scans `events/all` (`events/all.jsonl`) for event records whose `key` contains `RADAR` or `DFS` (case-insensitive), grouping hits by AP MAC and channel (`parameters.DEVICE.id`, `parameters.AP.id`, or `ap`, paired with `parameters.CHANNEL`, `parameters.FROM_CHANNEL`, or `channel`). If `events/all.jsonl` is absent or unreadable, it emits `INDET`. For each `(device, channel)` pair, it emits `Info` at `>= 2` hits and `Warn` at `>= 3` hits (`High` confidence), noting any event-stream retention gaps that render the observed count a lower bound.

### Best practice & how to reason about it

A single isolated vacate over months is normal DFS operation; recurring hits on the same AP and channel cause repeated voice/video drops and collapse your channel reuse plan as displaced APs pile onto fallback channels. To falsify DFS as the source of disruption, move that AP's 5 GHz radio to a non-DFS UNII-1 (36–48) or UNII-3 (149–161) channel and confirm zero vacate events in `events/all` over an equivalent calendar window; if churn stops, exclude that DFS channel on that AP.

## `governance.collector_behind_binary`

**When the scheduled collector binary lags behind the analysis binary, newer snapshots silently omit planned controller surfaces unless the reachability matrix is audited.**

### What's going on

`uniscope` decouples unattended collection (`cron` or `launchd` appending raw snapshots to disk) from interactive inspection. When you rebuild or upgrade `uniscope` in your interactive shell path while an older binary keeps running in a background service—or when a run skips time-bounded endpoints because the system clock was unavailable—newly registered controller surfaces are never fetched. In `uniscope`, a surface missing from a snapshot is a different metrological fact from an endpoint returning `{"data":[]}`: downstream rules must emit `INDET` rather than hallucinate a clean bill of health. Comparing version strings alone fails both ways: package versions stay constant across commits between releases, while git revisions differ across commits that never touch the endpoint registry.

### What `uniscope` checks

`uniscope` compares the endpoint names recorded in the newest snapshot's reachability matrix (`snapshot.fetches`) against the closed set of surfaces returned by `snapshot_plan` (`Meta` class). When every planned surface is recorded, the rule stays quiet. When one or more planned surfaces are missing from `snapshot.fetches`, it emits a `Warn` (`High` confidence) finding on `collector`, naming the exact absent surfaces alongside `snapshot.collector` and the running binary version.

### Best practice & how to reason about it

A flight recorder must verify its own coverage before you trust silence in higher-layer rules. Run a fresh snapshot directly with the current binary and confirm every planned surface lands in `snapshot.fetches`:

```sh
uniscope collect --snapshot
```

If manual collection records the full planned set, update the binary path or service copy invoked by `launchd` or `cron`. If surfaces remain missing even under the current binary, inspect `snapshot.fetches` for the per-surface refusal or transport error recorded during collection.

## `governance.collector_transport_failures`

**Failed or interrupted background collection runs create blind spots in the longitudinal log that look identical to quiet intervals unless tracked out-of-band.**

### What's going on

Longitudinal diffing and counter analysis depend on regular sampling intervals to bound *when* a setting changed or a symptom started. When an unattended `collect` run aborts—because an OS keychain locked while the host slept, a controller session expired, a TLS handshake reset, or the host lost power mid-write—no snapshot is written for that tick. If an analyzer inspected only surviving snapshots, a six-hour collection outage would be indistinguishable from six quiet hours on the network. Recording every collection attempt in an append-only run ledger exposes silent scheduler failures, while unparsable lines in that ledger expose torn writes from killed processes or interrupted disk I/O.

### What `uniscope` checks

`uniscope` evaluates the trailing 50 readable records (`RECENT_COLLECTOR_RUNS_WINDOW = 50`) plus any unparsable lines in `collector_runs.jsonl` (`Meta` class, `High` confidence, subject `collector`). When zero failures and zero malformed lines exist, it emits nothing. When `failed == 0` but unparsable lines appear, it emits `Info` flagging torn-write corruption. When `failed > 0` (`ok: false`), it emits `Info` below a 10% failure rate and `Warn` at or above 10% (`failed * 10 >= total`), reporting the failure rate, UTC timestamp, run mode, and sanitized error text of the latest failure.

### Best practice & how to reason about it

Separate scheduler-environment bugs from controller outages by running an interactive collection and watching `collector_runs.jsonl`:

```sh
uniscope collect --snapshot
```

If interactive runs append consecutive `ok: true` records while scheduled runs fail, inspect the background execution environment—keychain unlock state, `PATH`, host sleep/wake network readiness, or service credentials—rather than blaming the UniFi controller, and check `collector_runs.jsonl` for any truncated line left by an interrupted write.
