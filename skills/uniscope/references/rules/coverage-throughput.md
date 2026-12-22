# Coverage & Throughput Rules

These four rules measure how completely `uniscope` classifies the controller's device schema and how reliably wireless clients sustain signal strength, physical-layer link rates, and frame delivery over time. Rather than trusting noisy single-snapshot point readings, the client rules evaluate multi-sample distributions or settled hourly medians and explicitly name the physical mechanisms the telemetry cannot tell apart.

Back to [Rule Index](README.md) · Related: [commands](../commands.md) · [config](../config.md) · [symptoms](../symptoms.md)

## `coverage.classification`

**Reports how many top-level `stat_device` fields remain unclassified and conservatively treated as configuration.**

### What's going on

Despite the `coverage.*` prefix, this rule measures schema coverage rather than radio-frequency (`RF`) reach. UniFi controllers return large objects in `stat_device` where persistent settings, firmware metadata, and live counters sit side by side without vendor schema labels. `uniscope` defaults conservatively: any field not listed as telemetry in the ruleset is treated as configuration, trading visible diff noise against the worse failure of missing an undocumented setting change. Surfacing that split turns an assumption buried in TOML into an explicit completeness metric.

### What `uniscope` checks

Over one snapshot, `uniscope` collects the union of top-level keys across all `stat_device` rows and splits them into classified telemetry and unclassified configuration (`Info` / `High`, `Site` scope `classification`). It emits `INDET` when the ruleset omits `stat_device`, when `stat_device` is missing, or when `stat_device` returns zero field-bearing rows. Two boundaries apply: the count is top-level only, so composite objects such as `port_table` count here even when nested telemetry leaves are excluded inside them, and `[[quiet]]` rules can suppress fields from human reports while keeping them in the log.

### Best practice & how to reason about it

Severity is `Info` by design so vendor object growth never pages an operator or alters exit codes. A single `check` run shows the standing unclassified pool; `diff` reveals which keys actually drift:

```sh
uniscope diff
```

- Triage fields reported as `vendor logged nothing for this field` in `uniscope diff`, which changed between snapshots while the vendor log stayed silent.
- Falsifier: if an unclassified key changes while the vendor's admin log names it, the vendor itself has qualified that key as configuration.

## `coverage.client_signal_sustained`

**Flags wireless clients whose median hourly uplink signal stays at or below the coverage threshold across settled hours.**

### What's going on

Received Signal Strength Indicator (`RSSI`), reported in negative `dBm` (decibels relative to one milliwatt), is logarithmic: `-80 dBm` delivers one-tenth the power of `-70 dBm`. Naive signal checks fail twice. Point readings jump on brief excursions — for example, a phone hitting `-86.66 dBm` for 1 of 23 hours while spanning `-68.92` to `-50.69 dBm` otherwise (observed on live UniFi controllers). Worse is uplink-versus-downlink vantage asymmetry: the controller records what the AP hears *from* the client's weaker radio, whereas the client decides when to roam from the stronger downlink beacon it hears *from* the AP.

### What `uniscope` checks

Using clocked snapshots, `uniscope` reads settled hourly buckets from `report_hourly_user` (never mixing partial hours with full ones) and requires at least `3` settled hours per client (`INDET` otherwise, noting when `3+` recent snapshots returned empty HTTP 200 rows alongside active `stat_sta` clients on UniFi Network 11.x). It emits `Warn` / `Medium` when the median is `<= thresholds.client_signal_dbm` (default `-72.0 dBm`, matching Mist's Coverage SLE; voice designs often use `-65` to `-67 dBm`):

```toml
[thresholds]
client_signal_dbm = -72.0
```

### Best practice & how to reason about it

This metric cannot separate distance, obstructions, low client transmit power, or AP receive sensitivity, and a clean median still hides brief bad hours. Two `report_hourly_user` limits also apply: its undeclared hourly mean shifts an even `-60`/`-80 dBm` split by `7.03 dB`, and having no `ap` key blends APs across mid-hour roams (observed on live UniFi controllers).

```sh
uniscope series --metric client.signal_dbm --subject aa:bb:cc:dd:ee:01
```

- Falsifier: a later window rising above `-72.0 dBm` in place proves a transient; healthy achieved `PHY` rates on a stationary client show the uplink budget costs nothing.

## `throughput.client_rate_concentrated_low`

**Identifies wireless clients whose sampled physical-layer link rate stays pinned at or below legacy OFDM floor rates.**

### What's going on

A Wi-Fi radio continuously adapts its physical-layer (`PHY`) link rate by stepping its Modulation and Coding Scheme (`MCS` — how many bits each symbol carries and how much error-correction padding protects them) up or down per frame. In `stat_sta`, the reported rate reflects only the last frame seen. Idle and power-saving devices routinely drop to base control rates between bursts: across one 77-client corpus, 66 clients swung more than `1.5x` and some swung `136x` (observed on live UniFi controllers). A single low reading therefore confuses power-save sleep with weak RF, and multiplying one snapshot rate by a day of bytes fabricates airtime cost.

### What `uniscope` checks

`uniscope` evaluates a proportion across clocked `stat_sta` snapshots, excluding confirmed wired-only clients and requiring at least `8` samples per wireless client (`INDET` if unclocked, empty, or under-sampled). It emits `Info` / `Medium` when at least `thresholds.legacy_rate_share` (`0.8`, four in five samples) sit at or below `thresholds.legacy_rate_kbps` (`6000.0 kbps`, the lowest 802.11a/g OFDM rate):

```toml
[thresholds]
legacy_rate_kbps = 6000.0
legacy_rate_share = 0.8
```

### Best practice & how to reason about it

Treat this finding as a capability-versus-duty-cycle distribution, never an airtime verdict. Because `uniscope` has no co-windowed byte-and-rate counter pair, an IoT sensor sending tiny keepalives at `6000 kbps` looks identical here to a distant laptop saturating the channel, and this rule cannot distinguish a 2.4-GHz/legacy radio, power saving, keepalive-only traffic, or true range limits.

```sh
uniscope series --metric client.rx_rate_kbps --subject aa:bb:cc:dd:ee:01
```

- Falsifier: capture snapshots while `aa:bb:cc:dd:ee:01` actively moves bulk traffic; samples climbing well above `6000 kbps` prove earlier readings reflected idle duty cycle, not link ceiling.

## `throughput.client_tx_retry_sustained`

**Flags wireless clients with persistently high transmit-retry percentages or fixed-AP pins holding them on weak links.**

### What's going on

Every unicast 802.11 frame requires an immediate link-layer acknowledgment (`ACK`); when none arrives, the transmitter backs off and retransmits, burning shared airtime and stalling upper-layer TCP congestion windows. High `wifi_tx_retries_percentage` in `stat_sta` looks like bad RF, yet two very different mechanisms produce it: genuine link loss (edge attenuation, hidden nodes, local interference) and normal 802.11 power-save transitions, where a battery-operated or IoT radio misses AP-queued frames while dozing (`powersave_enabled`). Separately, locking a client to one AP (`fixed_ap_enabled`) forces sticky edge retries when a closer AP exists.

### What `uniscope` checks

Over clocked `stat_sta` snapshots (excluding wired-only clients and dropping conflicting co-temporal values), `uniscope` runs two checks:

- **Sustained TX retries (`Warn` / `Medium`):** Needs `>= 8` retry-bearing snapshots and `>= 8` client samples (`INDET` otherwise), firing when median `wifi_tx_retries_percentage >= thresholds.client_tx_retry_pct` (`20.0%` default). Because the controller leaves the trailing interval undocumented, the median counts how often instants read high, paired with AP(s), uplink `signal`, and `powersave_enabled` share.
- **Weak fixed-AP pin (`Info` / `High`):** Fires when newest `stat_sta` sets `fixed_ap_enabled = true` while median uplink `signal <= thresholds.client_signal_dbm` (`-72.0 dBm`) over `>= 3` samples.

```toml
[thresholds]
client_tx_retry_pct = 20.0
client_signal_dbm = -72.0
```

### Best practice & how to reason about it

Compare `powersave_enabled` share against median uplink `signal` before changing channels or power: high retries alongside strong signal and persistent power save often reflect sleep transitions rather than interference, though `stat_sta` cannot distinguish them.

- Falsifier: observe `aa:bb:cc:dd:ee:01` while actively awake and transferring data; retries falling below `20.0%` refute an RF fault, and disabling `fixed_ap_enabled` tests whether a nearer AP serves it better.
