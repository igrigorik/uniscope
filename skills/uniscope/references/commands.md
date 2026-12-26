# Commands and what their output means

What each `uniscope` command prints, and how to read it. Every command has `--help`, and that is the authority on flags.

Related pages: the ruleset file is in [`config.md`](config.md); collection, scheduling and `doctor` are in [`operations.md`](operations.md); designing a change and reading its grade is in [`experiments.md`](experiments.md); which commands to run for which complaint is in [`symptoms.md`](symptoms.md).

The transcripts on this page are generated. [`tests/doc_transcripts.rs`](https://github.com/igrigorik/uniscope/blob/main/tests/doc_transcripts.rs) builds a small log from a made-up controller (two access points and a morning of collection, nothing captured from a real network), runs these commands over it, and fails if a line here differs from what the binary prints. Long output is shortened, and says how much it leaves out.

## At a glance

| Command | Question it answers | Reads |
|---|---|---|
| `collect` | none; it records | the controller |
| `inspect` | What is set and what is it doing, right now? | the newest snapshot |
| `check` | What is measurably off, and what would prove that wrong? | the newest snapshot for settings, every snapshot (or `--since`) for measurements |
| `diff` | What changed between two snapshots, and did anything log it? | two snapshots, the event log, the ledger |
| `history` | What has this setting done over time, including changes that were undone? | every snapshot (or `--since`) |
| `series` | How has one metric moved for one subject (or across subjects)? | every snapshot (or `--since`) |
| `predict` | none; it records what a change is expected to do | the newest snapshot, to validate the record |
| `grade` | Did the recorded predictions hold? | the ledger and the log |
| `config` | Where does `config.toml` live, and what are its defaults? (`init` writes a starter) | the embedded default ruleset |
| `skills` | Which skill pages ship in this binary? (`add` installs, `show` prints) | the embedded skill bundle |
| `doctor` | Is the tool itself healthy? | the ruleset, credentials, the log, the record of runs |
| `migrate` | Bring local store schema and `[capture]` scrub rules up to date (`--dry-run` previews) | snapshots, event streams/archives, collector runs |
| `prune` | What local snapshots and closed event archives are past retention? (`--apply` deletes) | snapshots, monthly event archives, the ledger |

`collect` and `doctor --controller` are the only commands that contact the controller. (`doctor` also does so when `UNIFI_CONTROLLER` is set in its environment.) `--data-dir` and `--site` are accepted before or after any subcommand.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Ran. `check` stayed below warn, `diff` found no loud change, `history` found no moved address |
| `1` | Ran. `check` reached warn, `diff` found a loud change, or `history` found a moved address. **This is a report, not a failure: read stdout** |
| `2` | Could not run: bad arguments, an unreadable log, a ruleset that does not parse |

`check` exits `0` on Info findings, accepted warnings, or `INDET` alone. `grade` exits `0` even when a prediction was refuted. `doctor` exits `0` when healthy and `1` when a check failed.

## `inspect`: the newest snapshot, as tables

```console
$ uniscope inspect radios
snapshot 2026-09-01T05-00-00Z  ·  b3538dcd3aea  ·  site default  ·  view: radios
DEVICE      MAC                RADIO  BAND  CFG_CH  OP_CH  BW  TX_DBM  CU%  OTHER%  STA
Hallway AP  aa:bb:cc:dd:ee:02  wifi1  na    auto    149    80  26      10   6       0
Hallway AP  aa:bb:cc:dd:ee:02  wifi0  ng    1       1      40  22      34   24      1
Office AP   aa:bb:cc:dd:ee:01  wifi1  na    44      44     80  22      12   5       2
Office AP   aa:bb:cc:dd:ee:01  wifi0  ng    6       6      20  15      18   8       1

$ uniscope inspect wlans
snapshot 2026-09-01T05-00-00Z  ·  b3538dcd3aea  ·  site default  ·  view: wlans
NAME          ON   BANDS  BTM  RRM  FT   PMF       WPA   DTIM(2/5)  ROAM_ASST
example-wifi  yes  2g,5g  yes  no   yes  disabled  wpa2  1/3        na:-75
```

`inspect` finds the newest snapshot by its filename stamp and decompresses only that one archive, however long the log is (except `inspect events`, which reads the stored event log directly and works even without snapshots). Duplicate access-point names are told apart by a MAC suffix. Every view takes `--json` and `--limit`; snapshot views take `--device` or `--band` where they apply, `inspect events` takes `--since <DURATION>` or `--after-ms <MS>`, and inapplicable flags or an unknown `--device` are refused with exit `2`.

| View | Shows |
|---|---|
| `inspect radios` | Each radio's configured channel (`CFG_CH`) beside the one it is operating on (`OP_CH`), width, transmit power, total airtime (`CU%`), airtime that is not the radio's own (`OTHER%`), and client count |
| `inspect neighbors --device <AP>` | Networks your access points hear, strongest first, with a flag where one overlaps the hearing radio's spectrum |
| `inspect wlans` | Each SSID without its secrets: bands, BTM (802.11v), RRM (802.11k), FT (802.11r), PMF, WPA mode, DTIM, and Roaming Assistant thresholds |
| `inspect ports` | Wired ports of switches and access points: link speed, errors, spanning-tree state/changes, PoE draw, and connected `PEER` (joined across `uplink`, `lldp_table`, and wired `stat_sta`). Devices that omitted `port_table` are listed separately; an empty `port_table: []` contributes no port rows |
| `inspect clients --limit 20` | Clients, wireless first with weakest signal on top (and `<switch>#<port>` for wired clients): AP/switch port, band, PHY rate, signal, retry percentage, and manufacturer `OUI` |
| `inspect wan` | The gateway's own view of its uplink: status, availability, probe latency, drops |
| `inspect all --json` | All six newest-snapshot views (`radios`, `neighbors`, `wlans`, `ports`, `clients`, `wan`) in one decompression, preserving per-surface `surface_absent` flags |
| `inspect events --since 24h` | Stored controller events across compressed monthly `events/archive/*.jsonl.zst` files and active `events/all.jsonl` (newest first, with rendered messages, explicit `gaps`, and `anomalies`). `--since` anchors on the event log's newest event or poll timestamp; `--after-ms <MS>` returns events strictly after that epoch millisecond (omit `--limit` when using `--after-ms` as a cursor) |

A snapshot holds what the controller returned during one collection run. A setting is exact for the moment it was fetched. A reading such as `CU%` or a retry percentage is the controller's trailing average over an interval it does not document. Neither says how long the value has held.

## `check`: findings, each with evidence and a falsifier

```sh
uniscope check                               # run every rule; a rule with missing input reports INDET
uniscope check --rule "governance.channel_*" # run matching rule(s); predicate-only sets load only the newest snapshot
uniscope check --since 7d                    # restrict measurement rules to snapshots from the last 7 days
uniscope check --since 7d --severity warn    # hide Info findings in the human output only
uniscope check --json                        # structured findings, indeterminates and rules_evaluated
uniscope check --explain governance.tx_power_band_imbalance  # RF/protocol explainer and best practices
uniscope check --list-rules                  # every rule this binary can run, grouped by domain
```

```console
$ uniscope check --severity warn
log: 4 snapshot(s), 2026-09-01T02-00-00Z .. 2026-09-01T05-00-00Z  ·  3 interval(s), ~60m typical
     longest 3 of 3 interval(s) between snapshots — nothing was recorded inside these, so a value that changed and changed back within one left no trace:
          1h00m  2026-09-01T02:00:00Z .. 2026-09-01T03:00:00Z
          1h00m  2026-09-01T03:00:00Z .. 2026-09-01T04:00:00Z
          1h00m  2026-09-01T04:00:00Z .. 2026-09-01T05:00:00Z
stored all events (full store): 2026-08-31T20:15:00Z .. 2026-09-01T03:30:00Z  ·  0 gap(s)  ·  last polled 2026-09-01T05:15:00Z

not evaluated on this log (7 of 36): capacity.radio_tx_retry_sustained,
  capacity.airtime_not_self_sustained, throughput.client_rate_concentrated_low,
  throughput.client_tx_retry_sustained, ap_health.cpu_elevated_above_baseline,
  ap_health.device_temperature_elevated, ap_health.vap_anomalies_persistent
  — the usable input each needs was absent or insufficient. See the INDET reasons; NOT the same as checked-and-clean.
snapshot 2026-09-01T05-00-00Z  ·  b3538dcd3aea
15 finding(s)  ·  9 indeterminate  ·  4 at warn or above
(11 info finding(s) hidden by --severity warn)

… (2 more block(s) of output not shown here) …

WARN   ap_health.uplink_speed_below_max Hallway AP:aa:bb:cc:dd:ee:02
       wired uplink negotiated 100 Mbps while `uplink.up == true`, below this device's local
       interface ceiling `uplink.max_speed` (1000 Mbps) at snapshot time. `uplink.max_speed`
       reflects the local port or cage ceiling, not peer capability. This is consistent with a
       damaged or marginal cable or termination, a lower-speed link partner (e.g., a 1G switch port,
       a 1G PoE injector on a 2.5G AP, a 1G SFP transceiver in a 10G SFP+ cage, or a 1G ISP ONT on a
       gateway WAN port), a port profile speed cap, or a NIC/port fault — and THIS MEASUREMENT
       CANNOT TELL THEM APART
       evidence: uplink.speed = 100 Mbps  (stat_device)
       evidence: uplink.max_speed = 1000 Mbps (local interface/cage ceiling, not peer capability)  (stat_device)
       evidence: uplink.type = wire  (stat_device)
       evidence: uplink.up = true  (stat_device)
       evidence: uplink peer = Core Switch (SW-8, aa:bb:cc:dd:ee:03)  (stat_device)
       falsifier: verify the link partner's advertised capability, SFP transceiver rating, or
                  upstream switch port profile (`speed_caps` / `media`) — if the peer itself caps at
                  100 Mbps, this is a link-partner ceiling rather than a cable or negotiation fault

WARN   roaming.client_ping_pong         phone-1:11:22:33:44:55:01
       ping-pong roaming between Office AP (aa:bb:cc:dd:ee:01) and Hallway AP (aa:bb:cc:dd:ee:02): 5
       immediate alternations within 1 hour (threshold 4, 6 total cross-AP roams on this pair;
       median -75.0 dBm -> -69.0 dBm (mixed-signal boundary oscillation; AP-side uplink RSSI)).
       Consistent with excessive cell overlap, a weak boundary between two APs, aggressive
       min-RSSI/roaming assistant kicks, or a client physically pacing between rooms.
       evidence: peak_1h_alternations = 5 (threshold 4)  (events/all)
       evidence: ap_pair = Office AP (aa:bb:cc:dd:ee:01) <-> Hallway AP (aa:bb:cc:dd:ee:02)  (events/all)
       evidence: peak 1h window = 2026-09-01T03:05:00Z .. 2026-09-01T03:30:00Z (6 roams in peak 1h episode; 6 total cross-AP roams on this pair)  (events/all)
       evidence: peak episode roam RSSI = median -75.0 dBm -> -69.0 dBm (mixed-signal boundary oscillation; AP-side uplink RSSI)  (events/all)
       evidence: threshold in force (thresholds.roam_ping_pong_count) = 4 alternations in 1h  (config)
       falsifier: confirm whether this client was stationary during 2026-09-01T03:05:00Z ..
                  2026-09-01T03:30:00Z; if stationary, adjust TX power symmetry or disable
                  min-RSSI/roaming assistant on Office AP (aa:bb:cc:dd:ee:01) and Hallway AP
                  (aa:bb:cc:dd:ee:02) and verify 1-hour alternations drop below 4

… (6 more block(s) of output not shown here) …

INDET  ap_health.cpu_elevated_above_baseline -
       too few clocked stat/device snapshots for a self-relative CPU baseline: 4 sample(s)
       available, need at least 12 (9+ baseline and 3 recent) — insufficient history, not quiet

… (2 more block(s) of output not shown here) …
```

Reading it, top to bottom:

- **The log line** says how many snapshots the report rests on, over what span, and the longest intervals between them. Nothing was recorded inside an interval, so a value that changed and changed back within one left no trace.
- **`not evaluated on this log`** lists rules whose input was absent or too thin. That is not the same as checked and clean. Each has an `INDET` entry giving the reason.
- **The counts line** gives findings, indeterminates, how many reached warn, and how many you accepted (see `[[context]]` in [`config.md`](config.md)).
- **A finding** starts with its severity (`INFO`, `WARN` or `CRIT`), the rule's name, and the subject it is about. Then:
  - the statement: what was measured, and the explanations the measurement cannot tell apart;
  - `evidence:` lines, each a named value and where it came from. A threshold that gated the finding is printed here with its key, such as `thresholds.roam_ping_pong_count`;
  - `falsifier:` the observation that would prove the finding wrong.
- **`INDET`** means the rule ran and refused, and says why. It is a result. It is neither "fine" nor "broken".
- **`accepted by you — reported, not counted`** marks a finding about a subject you accepted. It still prints in full and no longer drives the exit code.

`--since` takes a duration such as `7d` or `36h`, counted back from the newest snapshot, not from the wall clock. It selects snapshots. An hourly bucket carried by one of those snapshots can describe an earlier hour, so a finding built on hourly buckets states its own span, and that span can start before the horizon. `--rule <RULE>` (repeatable or comma-separated, exact ID or `*` glob; quote globs for your shell) evaluates only matching rules and refuses unknown patterns with exit `2`; when every selected rule is a predicate and `--since` is omitted, `check` reads only the newest snapshot. `--severity warn` changes only what the human output shows: it prints how many Info findings it hid, always prints every `INDET`, and leaves the exit code and `--json` as they were.

Severity is not urgency. A warning says a value crossed a threshold someone chose, and names that threshold.

### What the rules cover

| Layer | What is reported |
|---|---|
| RF and spectrum | `"auto"` or maximum transmit power on a multi-AP site, 2.4 against 5 GHz power imbalance, configured against operating channel or width, 2.4 GHz channels off 1/6/11 or at 40 MHz, spectral overlap between your own access points, strong overlapping neighbors, sustained airtime that is not the radio's own, sustained retries per access point and per radio, recurring radar events |
| Roaming and clients | A↔B ping-pong roaming with the signal at each roam, roams entered at very weak signal or ending weaker, clients another access point has heard better, sustained weak signal, PHY rate concentrated at the low end, sustained retries per client |
| WLAN and roaming controls | Min-RSSI and Roaming Assistant thresholds in force, SSID count, legacy rates, DTIM, 802.11r without 802.11k, WPA2 and PMF posture |
| Wired, PoE and mesh | Uplinks negotiated below the port's own ceiling, port speed drops over time, climbing error, flap and spanning-tree counts, high PoE budget use, wired uplinks that became wireless, repeated mesh link flaps |
| Device health and WAN | CPU above each device's own baseline, elevated temperature, uptime resets consistent with a reboot, persistent per-SSID anomaly counters, gateway WAN outages, probe latency and drops |
| Governance and the log itself | The controller optimizer's settings, firmware skew across identical models, how many controller fields are unclassified, a collector older than the binary reading its log, repeated collection failures |

The wired, device and WAN layers are there because an access point stuck at 100 Mbps, or a degraded uplink, looks like bad Wi-Fi to everyone using it. Each rule's full explainer and best-practice guidance lives under [`rules/README.md`](rules/README.md) (or `uniscope check --explain <RULE>`).

The complete list, as this binary prints it:

```console
$ uniscope check --list-rules
uniscope check — 36 deterministic rules

Governance & WLAN:
  governance.channel_auto                   predicate    needs stat_device
  governance.channel_not_in_effect          predicate    needs stat_device
  governance.width_not_in_effect            predicate    needs stat_device
  governance.tx_power_auto_or_max           predicate    needs stat_device
  governance.tx_power_band_imbalance        predicate    needs stat_device
  governance.band_2g_overlap_risk           predicate    needs stat_device
  governance.min_rssi_active                predicate    needs stat_device
  governance.wlan_roaming_assistant_active  predicate    needs rest_wlanconf
  governance.wlan_protocol_hygiene          predicate    needs rest_wlanconf
  governance.optimizer_state                predicate    needs get_setting
  governance.firmware_skew                  predicate    needs stat_device
  governance.dfs_radar_recurring            measurement  needs events/all
  governance.collector_behind_binary        predicate    needs snapshot.fetches
  governance.collector_transport_failures   predicate    needs collector_runs.jsonl

Capacity & Interference:
  capacity.own_site_channel_overlap         predicate    needs stat_device
  capacity.neighbor_cci_strong              predicate    needs stat_device, stat_rogueap
  capacity.ap_retry_share                   measurement  needs report_hourly_ap
  capacity.radio_tx_retry_sustained         measurement  needs stat_device
  capacity.airtime_not_self_sustained       measurement  needs stat_device

Coverage & Throughput:
  coverage.classification                   predicate    needs stat_device
  coverage.client_signal_sustained          measurement  needs report_hourly_user
  throughput.client_rate_concentrated_low   measurement  needs stat_sta
  throughput.client_tx_retry_sustained      measurement  needs stat_sta

Roaming:
  roaming.client_alternate_ap_observed      measurement  needs stat_sta
  roaming.client_ping_pong                  measurement  needs events/all
  roaming.client_roam_sticky_or_degraded    measurement  needs events/all

AP & Wired Health:
  ap_health.uplink_speed_below_max          predicate    needs stat_device
  ap_health.poe_budget_high                 predicate    needs stat_device
  ap_health.port_speed_renegotiated         measurement  needs stat_device
  ap_health.port_errors_or_flaps_climbing   measurement  needs stat_device
  ap_health.cpu_elevated_above_baseline     measurement  needs stat_device
  ap_health.device_temperature_elevated     measurement  needs stat_device
  ap_health.device_reboot_observed          measurement  needs stat_device
  ap_health.vap_anomalies_persistent        measurement  needs stat_device
  ap_health.mesh_backhaul_degraded          measurement  needs stat_device, events/all

WAN:
  wan.health_degraded                       measurement  needs stat_health, events/all

Scope:
  predicate    reads the newest snapshot only
  measurement  reads the whole log (or --since window)

Static capability list (prints the same without a log). A listed rule may still
not run if the surface it needs was missing; read `rules_evaluated` in
`uniscope check --json` for what actually ran.
```

## `diff`: what changed, and whether anything logged it

```sh
uniscope diff                              # the newest two snapshots
uniscope diff --since 24h --with-metrics   # against a snapshot at least 24h older, with before/after medians
uniscope diff --all                        # include changes your [[quiet]] rules mute
```

```console
$ uniscope diff
diff 2026-09-01T04-00-00Z .. 2026-09-01T05-00-00Z
1 config change(s)

  ⚠ UNLOGGED  stat_device[Hallway AP].radio_table[wifi0].ht
    20 → 40
    ↳ no prediction in the ledger accounts for this change
    ↳ UNLOGGED: no admin-plane event in a gap-free window covering this interval.
      This is the strongest statement here, and it has a precondition the tool cannot check: that the field is a SETTING. An unclassified reading that moves on its own draws this same marker — see `coverage.classification` in `check` for how many fields are unclassified.

  bounded by [2026-09-01T04-00-00Z … 2026-09-01T05-00-00Z] — exact timing only where an event corroborates

$ uniscope diff --since 3h --with-metrics
diff 2026-09-01T02-00-00Z .. 2026-09-01T05-00-00Z
2 config change(s)

  ✓ ATTRIBUTED pred-50cf50c66e43  stat_device[Office AP].radio_table[wifi0].channel
    11 → 6
    ↳ corroborated by event act-002 (actor: admin) at 2026-09-01T02:10:00Z
    ├─ ap.tx_retry_pct (aa:bb:cc:dd:ee:01): 15.0 -> 5.0% (delta -10.0%; 24 before vs 2 after)
    └─ attributed to pred-50cf50c66e43 — grade via `uniscope grade --id pred-50cf50c66e43`

  · vendor logged nothing for this field  stat_device[Hallway AP].radio_table[wifi0].ht
    20 → 40
    ↳ our field-level log covers through 2026-09-01T05:15:00Z (window ends 2026-09-01T05:00:00Z) and names no change to this field

  bounded by [2026-09-01T02-00-00Z … 2026-09-01T05-00-00Z] — exact timing only where an event corroborates
```

In the log behind these transcripts, somebody pinned one radio's channel in the console at 02:10, after recording a prediction about it. At 04:20 another radio's width changed and the controller logged nothing.

Each change is printed as an address, such as `stat_device[Hallway AP].radio_table[wifi0].ht`, with its old and new value. The label in front says what is known about where the change came from:

| Label | Meaning |
|---|---|
| `✓ ATTRIBUTED <id>` | A prediction recorded no later than the start of the diff window claims this change, and was still live at the window's end |
| `⚠ UNLOGGED` | No prediction claims the change, the field is treated as configuration, the event log covers the whole bracket with no gap and no unreadable line, and the controller logged no admin change at all in it |
| `· vendor logged nothing for this field` | No prediction claims the change. The controller did log admin changes in the bracket, the field-level log covers all of it, and none of them matches this field. The same change reads as `⚠ UNLOGGED` over a narrower bracket in which nobody touched the console |
| `· co-occurring event` | No prediction claims the change, and exactly one record in the controller's admin log matches it, in the bracket or within five seconds of it. A record matches when it names the field, any device or network it identifies is the one that changed, and its old and new values agree with the change wherever both give one; a value either side withholds is not compared. The line below gives the event and its actor |
| `? coverage unproven` | The tool cannot say, and the next line gives the reason: the event log is absent, stale, has a gap or has unreadable lines; or the detailed admin records cannot be shown to cover the whole bracket; or more than one admin record matches the change. It will not accuse the controller over a window it cannot prove it was watching |

Four things to keep in mind when reading it:

- **`⚠ UNLOGGED` has a precondition the tool cannot check:** that the field is a setting. A reading the tool has not classified, moving on its own, draws the same label. `coverage.classification` in `check` says how many fields are unclassified.
- **`⚠ UNLOGGED` does not say who made the change.** It says the log holds no record of one. The controller acting on its own, another tool, and a person whose action went unrecorded all leave the same trace.
- **An event beside a change is corroboration, not authorship.** `corroborated by event … (actor: admin)` means an admin record naming this field falls in the bracket.
- **`bounded by […]`** is the bracket: the change happened somewhere between those two snapshots. The exact time is known only where an event supplies it.

With no `--since`, `diff` compares the newest snapshot with the one before it. `--since 24h` picks the newest snapshot at least that much older. If the log does not reach that far it refuses, exits `2`, and says how far back the log goes. A result of no changes means nothing differs between those two snapshots, not that nothing happened between them.

`--with-metrics` puts before-and-after medians of a few metrics beside each device change. The two windows are not matched for time of day or load, the sample counts are shown, and the comparison is correlational.

## `history`: every observed transition

```sh
uniscope history                                             # everything that moved, across the whole log
uniscope history --since 30d                                 # restrict to snapshots from the last 30 days
uniscope history "stat_device[*].radio_table[*].channel"     # filter by address, in the spelling diff prints
```

```console
$ uniscope history
4 snapshots · 2026-09-01T02:00:00Z .. 2026-09-01T05:00:00Z · median gap 60m · longest gap 60m
watched 152 addresses · 2 moved

stat_device[Office AP].radio_table[wifi0].channel  (aa:bb:cc:dd:ee:01)  11 → 6  within 1h00m ending 2026-09-01T03:00:00Z  (held 1 sample(s), span unobservable from one sample)
stat_device[Hallway AP].radio_table[wifi0].ht  (aa:bb:cc:dd:ee:02)  20 → 40  within 1h00m ending 2026-09-01T05:00:00Z  (held 3 sample(s), 2h00m)

… (1 more block(s) of output not shown here) …
```

`diff` compares two snapshots and is blind to anything that changed and changed back between them. `history` compares each address's consecutive observations, so a change that was undone appears as two transitions.

- A transition line gives the address, the old and new value, and a bracket such as `within 1h00m ending 2026-09-01T03:00:00Z`: the change happened inside that interval, and the log cannot say when.
- `held N sample(s)` says how long the old value had been observed before it changed.
- `watched and never observed to differ` lists addresses that were compared and did not move, each with how many snapshots carried it. It is a statement about those observations, not about the intervals between them.
- `history` does not attribute. For who or what, run `diff` over the bracket.

The filter is a glob over the address as printed, MAC included (quote `*` globs for your shell; combining a MAC and path works in either order, such as `"*aa:bb:cc:dd:ee:01*port_table*"` or `"*port_table*aa:bb:cc:dd:ee:01*"`), and `--since <DURATION>` restricts the run to trailing snapshots within that horizon of the newest clocked snapshot. There is no `--device` flag: the brackets hold the device's name, not its MAC, so `stat_device[aa:bb:…]` matches nothing. To find how an address is spelled, including one that has never changed, filter loosely: `history "*tx_power*"` or `history "*aa:bb:cc:dd:ee:01*"` lists every watched address that matches. A filter that matches nothing is refused, so that a typo is not read as "nothing changed".

## `series`: one metric, one subject, over time

```sh
uniscope series --list-metrics                                            # every metric, its unit and kind
uniscope series --metric client.tx_retry_pct --since 7d                   # active subjects + usable count, median, IQR, last point
uniscope series --metric ap.tx_retry_pct --subject aa:bb:cc:dd:ee:01 --since 48h
```

Omitting `--subject` prints a summary table (`SUBJECT`, `NAME`, `USABLE`, `MEDIAN`, `IQR`, `LAST_POINT`), optionally scoped by `--since` or emitted as `--json`; passing `--subject` prints the point series plus a `summary` quartile footer.

There are two kinds of metric, and `series` never mixes them:

- **A vendor bucket** is an aggregate the controller computed over an hour. A bucket is treated as settled only once its hour had closed before the snapshot that carried it. If a later snapshot reports a different value for an earlier bucket, that is flagged.
- **An instant** is a value read from one snapshot. It covers no span, and the output says so.

Every metric this binary can build:

```console
$ uniscope series --list-metrics
uniscope series — 10 time-series metrics

Vendor Buckets (hourly controller aggregates):
  ap.tx_retry_pct             unit:%     subject:ap  (needs report_hourly_ap)
    share of the AP's transmit attempts that were retries, over the bucket, from the controller's
    own aggregate: tx_retries / wifi_tx_attempts
  client.signal_dbm           unit:dBm   subject:user  (needs report_hourly_user)
    the AP's received signal strength for this client, in dBm, aggregated over the bucket by the
    controller

Snapshot Instants (sampled once per snapshot):
  client.rx_rate_kbps         unit:kbps  subject:mac  (needs stat_sta)
    the last negotiated PHY rate the AP recorded for this client, in kbps, sampled once per snapshot
  client.ap_signal_dbm        unit:dBm   subject:mac  (needs stat_sta)
    the signal strength one associated AP heard from this client at the instant of a snapshot, in
    dBm
  client.tx_retry_pct         unit:%     subject:mac  (needs stat_sta)
    the AP-reported transmit retry percentage (`wifi_tx_retries_percentage`) for a wireless client
    at the instant of a snapshot, from `stat_sta`
  radio.tx_retry_pct          unit:%     subject:mac:radio  (needs stat_device)
    the per-radio transmit retry percentage (`radio_table_stats[].tx_retries_pct`), sampled once per
    snapshot
  radio.airtime_not_self_pct  unit:%     subject:mac:radio  (needs stat_device)
    non-self channel airtime (`cu_total - cu_self_rx - cu_self_tx` from `radio_table_stats[]`),
    sampled once per snapshot
  device.cpu_pct              unit:%     subject:mac  (needs stat_device)
    the device's CPU utilisation percentage as the controller reported it at the instant of a
    snapshot
  device.uplink_speed_mbps    unit:Mbps  subject:mac  (needs stat_device)
    the device's negotiated wired uplink speed (`uplink.speed`), in Mbps, sampled once per snapshot
    when `uplink.type == "wire"`, `uplink.up == true`, and `uplink.speed > 0`
  wan.latency_ms              unit:ms    subject:subsystem  (needs stat_health)
    the controller gateway's instantaneous external echo/probe latency (`www.latency`) in
    milliseconds from `stat_health`, sampled once per snapshot

An INSTANT is one reading at snapshot time (covers no interval). A VENDOR
BUCKET is the controller's aggregate over a stated span. Reading one as the
other is a measurement error.

Full caveats print with each series. Discover subjects via `check` or by
running `uniscope series --metric <METRIC>` without `--subject`.
```

## `predict` and `grade`: record an expectation, then score it

The order is `collect`, `predict`, make the change somewhere else (Console UI, `unifi-mcp`, or Terraform), `collect`, `diff`, `grade`.

```sh
# Preview and proofread the record first. The ledger has no edit or delete.
# (On Network 11.x where ap.tx_retry_pct has 0 rows, use radio.tx_retry_pct on <mac>:wifi0.)
uniscope predict --dry-run \
  --hypothesis "Pinning Office AP 2.4 GHz from ch 11 to ch 6 will reduce median TX retries below 10%" \
  --claim-surface stat_device --claim-entity aa:bb:cc:dd:ee:01 --claim-path "radio_table[wifi0].channel" \
  --expect-metric ap.tx_retry_pct --expect-subject aa:bb:cc:dd:ee:01 \
  --expect-stat median --expect-below 10 --expect-min-samples 2 --by 3h

# Run it again without --dry-run to append it. Then make the change.
```

```console
$ uniscope grade
ledger: 1 prediction(s), 2026-09-01T02:00:00Z .. 2026-09-01T02:00:00Z

  pred-50cf50c66e43 CONFIRMED     median 5.0 vs "below 10"
                                  "Pinning Office AP 2.4 GHz from ch 11 to ch 6 will reduce median TX retries below 10%"
                                  median ap.tx_retry_pct on aa:bb:cc:dd:ee:01 · min 2 · due 2026-09-01T05:00:00Z
                                  baseline (24 settled): min 14.0 · p10 14.0 · q25 14.8 · median 15.0 · q75 15.2 · p90 16.0 · max 16.0 · IQR 0.5
                                  claimed: stat_device:radio_table[wifi0].channel @aa:bb:cc:dd:ee:01
                                  claim observed: 1/1 claimed path(s), 1 transition(s), first bracket 2026-09-01T02:00:00Z .. 2026-09-01T03:00:00Z
                                  2 sample(s) from 1 snapshot(s)

  last 30d   1 confirmed · 0 refuted · 0 indeterminate · 0 pending
  lifetime   1 confirmed · 0 refuted · 0 indeterminate · 0 pending   (1 settled of 1)
```

In the log behind this transcript, the command above was run at 02:00.

`predict` checks the claimed `(surface, entity, path)` against the newest snapshot and refuses one that matches nothing. It records the metric's spread before the change (quartiles and `IQR`), and requires a statistic (`median`, `p90`, `p10`, `min` or `max`), a minimum sample count, and a deadline (`--by`). The record is dated from the newest snapshot in the log, not from the wall clock. `--expect-metric` takes only names that `series --list-metrics` prints; a rule name from `check` is not a metric.

With no arguments `grade` lists pending predictions, and settled ones that were recorded in the 30 days before the newest snapshot, with lifetime totals. `--all` lists every one, and `--id` selects one.

`grade` counts only readings taken after the record and up to its deadline, and gives one of four verdicts:

| Verdict | Meaning |
|---|---|
| `CONFIRMED` | The statistic landed inside the bound that was recorded |
| `REFUTED` | It landed outside |
| `INDETERMINATE` | It cannot be settled, and the line says why: for example too few samples arrived before the deadline, or the record states no bound |
| `PENDING` | The log has not reached the deadline yet. Deadlines are measured against the log's clock, so collecting is what moves it |

Below the verdict, the `claim` line says whether the configuration the record named was seen to change after it was recorded:

| Line | Meaning |
|---|---|
| `claim observed: 1/1 claimed path(s) …` | Every claimed path changed after the record, with the bracket of the first change. What it changed to is not checked |
| `claim PARTIALLY observed` | Some claimed paths moved and some did not, or a move straddles the deadline |
| `claim NOT observed in history` | No claimed path moved. The experiment may not have run |
| `claim check: …` | It could not be checked, with the reason |

A confirmed prediction shows that the metric did what was recorded in advance. It does not show that the change caused it. A second prediction about a subject the change did not touch, linked with `--control-of <PREDICTION_ID>`, is how to tell the change from a shift that affected everything.

## Machine output

`collect`, `check`, `diff`, `history`, `inspect`, `series`, `predict`, `grade`, `doctor`, `migrate`, `prune`, `skills list` and `skills add` take `--json` (`series --json` emits the subject summary table without `--subject` or one series with it; catalog/explainer flags `--list-metrics`, `--list-rules`, and `--explain` are text-only). JSON output is not escaped for terminals and can contain hostnames, MAC addresses and free text from the controller or ledger.

## `config`, `migrate`, `prune` and `skills`

`uniscope config init --controller https://192.168.1.1` writes a starter `config.toml` (refusing to overwrite unless `--force` is passed), `uniscope config path` prints the resolved config file path, and `uniscope config defaults` prints the embedded `config/default.toml`. See [`config.md`](config.md).

`uniscope migrate` upgrades local site stores across `SCHEMA` cutovers and purges fields matched by updated `[capture].scrub` rules across snapshots, event streams, monthly archives, and `collector_runs.jsonl` while preserving `ledger.jsonl` (`--dry-run` previews without modifying files). See [`operations.md`](operations.md#store-upgrades-and-migrate).

`uniscope prune` previews local snapshots and closed monthly event archives (`events/archive/YYYY-MM.jsonl.zst`) older than `[retention]` (`365d` by default) or `--older-than <DURATION>`, and deletes them only when `--apply` is passed. See [`operations.md`](operations.md#retention-and-prune).

`uniscope skills list` lists `SKILL.md` and the 12 bundled reference and rule-explainer pages (13 files total). `uniscope skills add` installs the directory into `~/.agents/skills/uniscope`, `uniscope skills show` prints `SKILL.md`, and `uniscope skills show references/commands.md` prints one page.
