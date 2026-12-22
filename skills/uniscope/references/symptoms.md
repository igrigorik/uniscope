# From a complaint to the commands that test it

Which commands to run for which kind of complaint, and what separates the possible explanations. What each command prints is in [`commands.md`](commands.md).

None of these chains ends in a cause. Each ends in a short list of explanations and the observation that would tell them apart.

## Before any of them

1. **Check the tool.** `uniscope doctor`. If collection has been failing, the log is older than it looks.
2. **Bound the log.** `check` opens with how many snapshots there are, over what span, and the longest interval between them. A claim like "it never used to do this" cannot be tested against a log shorter than the claim.
3. **See what changed.** `diff --since <a horizon that covers the complaint>`, no longer than the span from step 2: `diff` refuses a horizon the log does not reach. A recent change is the strongest lead there is, and it costs one command.
4. **Read the refusals.** In `check`, read the `INDET` entries before the findings. If the tool could not measure something central to the complaint, that shapes everything after.

## Scoping a long log

On a log of weeks or months, old incidents and devices that have since left drown out the present. Use `check --since 7d` and `history --since 7d` (or a horizon matched to the complaint), and keep the two scopes apart in what you say: a finding that clears under `--since 7d` is historical, not necessarily gone from the full log.

Where Info output is dense, start with `check --since 7d --severity warn`. It prints how many Info findings it hid and always prints every `INDET`. Then read the full `check --since 7d` for a complete audit, or when following a reboot, a WLAN-settings lead, or the snapshot-sampled retry rules, which report at Info. When checking a specific subsystem or verifying that a config edit took effect, pass `--rule "<ID_OR_GLOB>"` (for example `check --rule "governance.channel_*"`); predicate-only selections read only the newest snapshot, while initial symptom triage should still run all rules so wired or uplink faults are not missed.

`diff --since <H>` and `check --since <H>` do not select the same thing. `diff` picks a baseline snapshot at or before `newest − H`, so across a gap in collection it can reach further back than `check` does. Read the dates in `diff`'s first line.

## By complaint

Follow a finding with `uniscope check --explain <RULE>` (for that rule's physics, starting targets, and benign exceptions — see [`rules/README.md`](rules/README.md)) and `inspect`, never by opening a snapshot archive.

| Complaint or lead | Commands, in order | What separates the explanations |
|---|---|---|
| **Retries on an access point, or channel overlap** | `inspect radios` → `inspect neighbors --device <AP>` → `inspect clients --device <AP>` → `series --metric client.tx_retry_pct --subject <MAC> --since 7d` | Read the overlap flags. A neighbor's signal and spectral overlap do not establish how much traffic it carries or that it is the cause. Check whether retries concentrate on one weak or power-saving client or spread across the radio; the `observer` in `client.tx_retry_pct` says which access point saw each sample. A passive scan does not show that a channel with no sighting is clean. Similar MAC prefixes between a neighbor and your own equipment are a lead about whose it is, never a match: confirm ownership with the operator |
| **Roaming complaints, or ping-pong** | `check --since 7d --rule "roaming.*"` (`roaming.client_ping_pong`, `roaming.client_roam_sticky_or_degraded`) → `inspect wlans` (`ROAM_ASST`, `RRM`, `FT`, `DTIM`) → `inspect radios` (`TX_DBM`, balance between bands) | Signal at each roam, Roaming Assistant thresholds and transmit power are things to compare, not a classifier. Oscillation near the `ROAM_ASST` threshold is consistent with the assistant disconnecting the client. Oscillation at strong signal is consistent with overlapping cells or a moving client. Oscillation at a weak boundary is consistent with power, placement, attenuation or movement. Use `history` to confirm the settings held during the episode, ask whether the client was moving, and test with a recorded prediction |
| **"Slow", "drops", or anything that might be wired, mesh or the uplink** | `inspect wan` → `series --metric wan.latency_ms --subject www --since 7d` → `inspect ports` → `check --since 7d` (`ap_health.port_errors_or_flaps_climbing`, `ap_health.mesh_backhaul_degraded`, `ap_health.device_reboot_observed`, `wan.health_degraded`) | Check the gateway's probes, Ethernet error, flap and spanning-tree counts, PoE draw and mesh uplink state before blaming radio. When a port flap, an access-point reboot and a mesh child changing parent have overlapping brackets, line the brackets up in `history` before concluding it is a cable or a loop |
| **"Did something change?"** | `diff --since <H> --with-metrics` → `history --since <H>` with a filter for settings: `history --since <H> "*radio_table*"`, and likewise `"rest_wlanconf*"`, `"get_setting*"`, `"*version*"`, `"stat_device[<AP name>]*"` | Separates changes made by a person or the controller, including ones that were undone, from readings the tool has not classified and from the field changes a controller upgrade produces. The before-and-after medians from `--with-metrics` are correlational even when a prediction claims the change |
| **A channel that is not where it was set** (`governance.channel_not_in_effect`, or a channel change nothing claims) | `check --rule "governance.channel_not_in_effect,governance.dfs_radar_recurring"`, plus `diff` / `history` when the configured channel itself moved | `check` automatically attaches recent radar/channel events when an operating channel diverges from its pin (radar moves the operating channel without changing config, so `diff` stays empty); use `diff` over the bracket when the configured `radio_table[].channel` itself changed. After a radar detection a DFS channel is unavailable for 30 minutes, so a radio that moved and cannot move back may be waiting out non-occupancy |

## When the hourly reports are empty

On UniFi Network 11.x, the controller's hourly report tables can come back with success and no rows. `check` reports that as a recorded fact. An empty answer is not a clean bill of health, and it is not a reason to stop.

Use what is sampled from snapshots instead:

- rules: `capacity.radio_tx_retry_sustained`, `capacity.airtime_not_self_sustained`, `throughput.client_tx_retry_sustained`, and `inspect clients` for the current picture;
- metrics, for `series`, `predict` and `grade`: `radio.tx_retry_pct`, `radio.airtime_not_self_pct`, `client.tx_retry_pct`, `client.ap_signal_dbm`, `client.rx_rate_kbps`, `device.cpu_pct`, `device.uplink_speed_mbps`, `wan.latency_ms`.

Run `series --metric <name> --since 7d` (without `--subject`) first to screen active subjects by usable sample count, median, IQR, and latest point timestamp.

## Complaints that name a time or a place

**A time.** The tool reports UTC. "Evenings" and "overnight" are local. Find out the offset before mapping any block of hours onto the complaint. If you cannot, give the block in UTC and say what it would mean under a couple of plausible offsets.

A finding says a condition held over its window, or for a setting, at the newest snapshot. When the complaint is about when ("it started Tuesday"), use `series` to see whether the condition is standing or began inside the complaint's window. A brief excursion and a sustained condition look the same in one aggregate and call for different responses.

**A place or a named device.** The log maps nothing to rooms, and many clients have no name or a randomised address. Get the device-to-room mapping, and confirm which MAC is meant, before answering.
