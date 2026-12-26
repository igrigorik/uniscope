# Configuration: the ruleset overlay

`uniscope` works with no configuration. Everything below is for when the shipped defaults are wrong about *your* network — and they will be, eventually, because what counts as "configuration" on a UniFi device is our opinion and the vendor changes the ground under it.

## Which section answers which need

| You want to | Section | In one line |
|---|---|---|
| Save controller URL, TLS mode, platform or default site | [`[controller]`](#controller--default-connection-settings) | Defaults for `collect`, `doctor --controller` and multi-site logs (never stores API keys) |
| Change default local retention horizons for `uniscope prune` | [`[retention]`](#retention--local-log-retention-defaults) | Defaults (`365d`) when `--older-than` is omitted; `collect` never deletes |
| Scrub extra sensitive or privacy-relevant fields before storage | [`[capture]`](#capture--extra-fields-scrubbed-before-storage) | Additive field or `<surface>[*].<path>` globs under `scrub`; run `uniscope migrate` to purge existing files |
| Stop a known, deliberate condition on one device (or one rule on it) from counting as a warning | [`[[context]]`](#context--what-you-know-that-the-controller-cannot) | `accepted = true` (optionally scoped by `rule = "..."`). Findings still print; they stop driving the exit code |
| Stop a field that churns from showing in `diff` | [`[[quiet]]`](#quiet--what-you-dont-want-to-hear-about) | A mute on the change's address, with an expiry date |
| Change the value at which a rule fires | [`[thresholds]`](#thresholds--what-counts-as-bad) | The finding names the key and the value in force |
| Tell the tool a field is a reading, or a setting after all | [`[classify.*]`](#classify--what-counts-as-configuration) | `also_telemetry` or `also_config` |
| Keep a secret's value out of `diff` and `history` | [`[output]`](#output--values-withheld-from-diff-and-history) | A name pattern under `redact` |

A small complete overlay. Write only what differs from the defaults:

```toml
[[context]]
match = "02:00:00:00:00:04"
text = "Mesh child, no ethernet available. Wireless backhaul is deliberate."
accepted = true                        # still shown, excluded from exit codes

[[quiet]]
match = "stat_device[*].led_override*"
why = "LED fields churn when opening the device panel."
expires = "2027-01-01"                 # evaluated against the snapshot clock, not wall time

[thresholds]
ap_retry_pct = 15.0                    # raise if 10% is too noisy for your deployment
roam_ping_pong_count = 4

[classify.stat_device]
also_telemetry = ["some_new_counter"]  # extend the shipped telemetry list without copying it
also_config = ["upgrade_state"]        # pull a field back into config tracking
```

After editing, run `uniscope doctor`: it reports whether the file loads. Then run the command you were tuning and read what changed.

## Where the file lives

```
$XDG_CONFIG_HOME/uniscope/config.toml     # if XDG_CONFIG_HOME is set
~/.config/uniscope/config.toml            # otherwise (Linux, macOS)
%APPDATA%\uniscope\config.toml            # Windows (else %USERPROFILE%\.config\uniscope\config.toml)
--config PATH                             # explicit, wins over all of them
```

A **missing** file is normal and silent. A **malformed** one is fatal on every command that reads it: `collect`, `check`, `diff`, `history`, `predict` and `grade` refuse to run, `doctor` reports it as a failed check, and `inspect` and `series` read `[controller].site` from the default path when `--site` is omitted. That asymmetry is deliberate: silently ignoring a config you believe is in force is the tool lying about what it watches, which is worse than not starting.

Unknown keys are **rejected**, not ignored. `also_telemtry = [...]` fails at load rather than quietly doing nothing.

Your file is an **overlay**, not a replacement. You write deltas; the shipped default supplies the rest. Print the embedded default offline with `uniscope config defaults`, print the resolved overlay path with `uniscope config path`, or write a commented starter file with `uniscope config init`. The default is [`config/default.toml`](https://github.com/igrigorik/uniscope/blob/main/config/default.toml) in the repository, heavily commented to explain *why* each choice is what it is.

## `[controller]` — default connection settings

Save the flags you would otherwise pass to every `collect` and `doctor --controller` call:

```toml
[controller]
url = "https://192.168.1.1"
tls_insecure = true            # optional, default false (still printed loudly on every run)
# platform = "unifi-os"        # optional: "unifi-os" | "classic"
# timeout_secs = 30            # optional, >= 1
# profile = "default"          # optional macOS Keychain profile
# site = "default"             # optional default --site
```

Precedence is CLI flag, then `UNIFI_CONTROLLER`, then `[controller]` in `config.toml`, then the built-in default. `[controller]` is excluded from the ruleset fingerprint so changing a controller address never moves snapshot drift metadata. `tls_insecure = true` applies only when using `[controller].url`; overriding the URL via `--controller <URL>` or `UNIFI_CONTROLLER` defaults back to certificate verification unless `--tls-insecure` is passed.

Two deliberate refusals: `api_key` is rejected here (API keys live in `UNIFI_API_KEY` or the macOS Keychain, never in a config file), and plaintext `http://` URLs are rejected here (`--allow-insecure-http` stays an explicit CLI flag). Having `[controller].url` set never causes bare `uniscope doctor` to touch the network — pass `uniscope doctor --controller` to probe it.

`uniscope config init --controller https://192.168.1.1 --tls-insecure` writes this starter file without overwriting an existing one (pass `--force` to replace).

## `[retention]` — local log retention defaults

Set the default age horizons used by `uniscope prune` when `--older-than` is omitted:

```toml
[retention]
snapshots = "365d"             # default: 365d (<N>d or <N>h, >= 1h)
events = "365d"                # default: 365d (<N>d or <N>h, >= 1h)
```

`collect` never deletes data; `[retention]` only governs explicit `uniscope prune` runs (`prune` defaults to a dry run unless `--apply` is passed). Omitting one key inherits its shipped `365d` default, and `[retention]` is excluded from the ruleset fingerprint so tuning disk retention never alters snapshot drift metadata.

## Why classification is a config file at all

The vendor mixes a device's settings and its live readings in one `stat/device` object with no naming convention separating them, and offers no config-only sibling: the request for one returns **404** on Network 10.5.67 (measured, with a control — a made-up path of the same family returns 400, so we can tell absence from malformation).

The two client projects we read do not draw this line either. `unpoller` models the device as one flat struct with `led_override` beside `rx_bytes` and no distinction, because a metrics exporter never needs one. The Art-of-WiFi PHP client ships one helper per intent (`rename_ap()`, `led_override()`) and no field schema at all. So any classification we ship is an opinion with a shelf life, and opinions with shelf lives belong in files you can edit.

The alternative, a list of the fields to watch, misses whatever its author did not think of. Measured on 2026-08-30: a single console rename moved 10 device fields (11 leaves, since `config_network` contributes two), and a projection listing four field names showed **one** of them.

## `[classify.*]` — what counts as configuration

One section per config-bearing endpoint.

```toml
[classify.stat_device]
mode = "exclude"        # or "all"
row_key = "mac"         # vendor field identifying a row
telemetry = ["uptime", "bytes", "*num_sta"]   # only meaningful for exclude
```

- `mode = "all"` — every field of every row is configuration. Right for `rest/*` endpoints, which are config-only by construction.
- `mode = "exclude"` — everything is configuration **except** `telemetry` patterns. Right for `stat_device`, where the vendor forces the mixture on us.

**The direction matters more than the contents.** With an exclusion list, a new vendor *setting* is caught automatically and a new vendor *counter* shows up as diff noise until you list it. An inclusion list fails the other way: new settings vanish silently. Noise you can see and silence; blindness you cannot. Wrong-and-loud beats wrong-and-silent.

Overlay verbs, so you never restate our list — and a delta-only overlay for a shipped surface can omit `mode` and `row_key` (they inherit from `config/default.toml`):

```toml
[classify.stat_device]
also_telemetry = ["some_new_counter"]   # extend ours
also_config    = ["upgrade_state"]      # remove from ours: treat as config after all
# mode         = "exclude"              # optional on shipped surfaces; required for new ones
# row_key      = "mac"                  # optional on shipped surfaces; required for new ones
# telemetry    = [...]                  # REPLACE ours wholesale (rarely what you want)
```

Only `*` is special in a pattern, and it matches any run of characters including `.` and `[`.

**Patterns can name nested paths.** Some vendor objects are configuration with readings inside them — a switch port carries `poe_mode` and `name` in the same object as `rx_bytes` and `poe_current`. Write those the way the report prints them:

```toml
also_telemetry = ["port_table[*].rx_bytes", "port_table[*].poe_current"]
```

Nested rows are joined on a stable identity (`port_idx` before `name`), so renaming a port shows up as one field edit rather than a port disappearing and another appearing.

An unlisted nested field is configuration, same as at the top level: a new vendor counter arrives as visible noise until you silence it, rather than vanishing because its name happened to match something else.

Two things to know about `also_config`/`also_telemetry` with nested paths. They match shipped patterns by **exact string**, so `also_config = ["port_table[*].rx_bytes"]` works and `also_config = ["port_table[5].rx_bytes"]` is a silent no-op — copy the pattern from `config/default.toml`, not the index from a report line. And `also_telemetry = ["port_table"]` excludes the whole table, if you would rather have the quiet.

## `[capture]` — extra fields scrubbed before storage

Built-in capture scrubbing always strips known credential fields (`x_*` secrets, passwords, passphrases, PSKs, tokens, PINs, qualified `*_key` secrets, inline VPN config blobs, and PEM/WireGuard/URL-credential/JWT secret shapes) before snapshots or events reach disk, recording withheld path names in each snapshot's `withheld` summary.

Use `[capture]` when you want additional fields stripped before local storage — either for local privacy (such as ISP or SNMP contact strings) or to drop a newly introduced vendor field immediately:

```toml
[capture]
scrub = [
  "stat_health[*].isp_name",
  "stat_device[*].snmp_*",
]
```

Patterns may be bare field globs (`"snmp_*"`, matched at any depth) or surface-qualified path globs (`"<surface>[*].<path>"`, validated against known surfaces at load). Rules are strictly additive over built-in credential scrubbing and reject patterns that match structural row-join or identity keys (`_id`, `mac`, `port_idx`, `key`, `name`, `timestamp`).

Adding a pattern hides matching fields from `diff`, `history`, and `predict` immediately on read, and `uniscope doctor` warns until you run `uniscope migrate` (preview first with `uniscope migrate --dry-run`) to purge those fields from historical files on disk.

## `[output]` — values withheld from `diff` and `history`

```toml
[output]
redact = ["x_*", "*key*", "*token*", "*secret*", "*password*", "*passphrase*", "*psk*", "*credential*"]
opaque_min_len = 48
```

Built-in `[capture]` scrubbing strips known credentials before storage, so stripped credentials leave no snapshot value change in `diff` or `history`. `[output]` is the independent report-time backstop for anything that remains on disk (such as non-credential `*key*` fields like `wireguard_public_key`, custom `[output].redact` patterns, or an unfamiliar field carrying a long opaque token): for those fields, the **change** is reported while the value is withheld.

This section governs the values `diff` and `history` print, in their human and JSON output (`uniscope doctor` also checks stored config projections against `opaque_min_len` as a canary for unfamiliar opaque tokens). It does not redact what other commands print: `inspect wlans` leaves secrets out by construction, and `check`, `inspect` and `series` print names, MAC addresses and readings as the controller gave them.

Two arms, because a list of names cannot survive a vendor field nobody has seen yet:

1. `redact` — name patterns, covering the families the vendor uses today.
2. `opaque_min_len` — name-independent: any value that is a long opaque hex/base64 run is withheld regardless of its field name, and the check recurses into objects and arrays so a key nested under a benign name is caught too. Both base64 alphabets are accepted.

Two residuals remain, and they are worth knowing: a **short** secret in an oddly-named field still prints, because the backstop needs length to be confident; and a secret with no opaque shape — a passphrase of ordinary words — depends entirely on arm 1.

The second arm exists because key names alone are not enough. Exclude-mode makes the whole device object configuration, which pulls in `syslog_key` (64 hex chars, present on every device) and `guest_token` — neither carries the `x_` prefix, so a redactor keyed only on that prefix would print both. The floor of 48 sits deliberately above Mongo-object-id length (24) so `_id` and `*_network_id` values, which you need to read, stay visible.

Your `redact` patterns **extend** ours, and `opaque_min_len` is only overridden if your file actually names it — so writing an `[output]` section containing only `redact` cannot silently reset the floor. The floor is an optional field rather than a defaulted one for exactly that reason: absence propagating instead of defaulting is the rule this project applies to measurements, and it matters for config too.

## `[thresholds]` — what counts as bad

Thresholds arrive **with the rule that needs one**, so this section grows one line at a time and never ahead of the rules. The comments in [`config/default.toml`](https://github.com/igrigorik/uniscope/blob/main/config/default.toml) give each key's evidence grade, instrument, and adjustment direction.

There is no agreed value for many of these numbers, which is exactly why they are yours to set. Commonly quoted lines for an acceptable 802.11 retry rate run from **5% to 25%**, and for a congested channel from **50% to 80%** utilization; none of those is cited here, and the shipped defaults that rest on them are graded Assumed in `config/default.toml`. Juniper Mist ships a default coverage threshold of **−72 dBm** ([Mist product updates, 7 October 2021](https://networkingdocs.hpe.com/documentation/us/en/software/mist/product-updates/2021/october-7th-2021-updates.html)), while voice designs are commonly specified at **−65 to −67 dBm**. A tool that baked one of those in would be laundering a choice as a citation.

So: each threshold ships as a value here with its source or explicit **Assumed** grade in a comment, the code holds only a fallback for when this section omits it, and **every finding gated by a threshold names the value that gated it** — because "SNR 18 dB is below the 25 dB minimum in force" is honest and "SNR 18 dB is too low" is physics-cosplay.

Direction belongs to the quantity, not the word “threshold.” Raising a positive retry share, airtime share, CPU delta, or minimum signal delta suppresses findings; raising a negative dBm lower-bound admits more. Each key's comment states its direction. Every value here is covered by the ruleset fingerprint recorded in each snapshot, so a change is on the record either way.

**Finding the key.** A finding gated by a threshold prints the key and the value in force among its evidence, for example `threshold in force (thresholds.roam_ping_pong_count) = 4 alternations in 1h`. Set that key under `[thresholds]`. There is no list of keys here to go stale; the finding and `config/default.toml` are the two places that name them.

## `[[quiet]]` — what you don't want to hear about

```toml
[[quiet]]
match   = "stat_device[*].led_override*"
why     = "LED fields churn whenever anyone opens a device panel."
expires = "2027-01-01"
```

Ordered, and **last match wins** — so a later, narrower rule can un-silence something a broader one caught:

```toml
[[quiet]]
match = "stat_device[*].*"          # everything on devices

[[quiet]]
match = "stat_device[*].channel"    # ...except channel
quiet = false
```

There is no `[[loud]]` section because loud is simply the default state.

`match` is compared with a change's address as `diff` prints it, such as `stat_device[Hallway AP].radio_table[wifi0].ht`. A `[[quiet]]` rule mutes changes. It has no effect on findings from `check`; for those, see `[[context]]` below.

`expires` is a date, not a duration, and it is checked against **the snapshot's own timestamp** rather than the wall clock — so a diff over archived artifacts gives the same answer next year as it does today. An unparseable date is fatal at load, because the natural downstream reading of a bad date is "never expires", which is exactly the rot the field exists to prevent.

`diff --all` shows what your rules suppress, and the summary always states the count — so you can tell that something is hidden without having to remember your own config file. That count is also the only alarm this tool raises about a mute: it deliberately does **not** warn you for silencing a "consequential" field, because deciding which fields those are would need a hand-maintained table that is wrong the day a new AP ships. The count costs one line and cannot go stale.

Quiet changes also stop driving the exit code, which is the point of muting for a cron job. They remain in the JSON report, marked `"quiet": true`.

**What quiet does not do:** a quiet change is still classified as configuration, still covered by the drift hash, and still in the raw log. Silencing suppresses *reporting*, never *recording*. You cannot use this file to make a change unrecorded — only unnagged.

## `[[context]]` — what you know that the controller cannot

```toml
[[context]]
match    = "02:00:00:00:03:93"
rule     = "ap_health.uplink_speed_below_max"  # optional rule ID or `*` glob
text     = "Fed by 1GbE US-8-150W PoE switch; 1000 Mbps uplink ceiling is expected."

[[context]]
match    = "02:00:00:00:03:94"
rule     = "governance.tx_power_band_imbalance"
text     = "2.4 GHz kept higher to reach detached garage IoT sensor."
accepted = true
```

A note attached to a device shows up under changes to it and under findings about it — once per subject, not once per field, because eleven identical annotations under eleven field changes on one switch is wallpaper.

**What `match` is compared with.** For a finding, the subject it is about:

| The finding is about | `match` can be |
|---|---|
| A device or a client | its MAC, or its name |
| One radio of a device | the device's MAC or name, or `<MAC>.<radio>` / `<name>.<radio>` (for example `02:00:00:00:03:93.wifi0`) |
| The site as a whole | `site`, or the scope the finding prints |

For a change in `diff`, `match` can be the device's MAC or name, the surface (`stat_device`), or the full address as printed. `*` matches any run of characters, so `match = "*"` attaches to everything; with `accepted = true` that accepts every finding at once, and no warning counts.

**Prefer the MAC over the name.** A name-keyed note orphans itself the moment the device is renamed — which is exactly the change you would most want annotated.

**Scope with `rule`, and choose `text`-only vs. `accepted = true` deliberately.** With `rule` omitted, `accepted = true` on a device applies to *every* finding about that device and its radios (and `text` attaches to its `diff` changes too). Pass `rule = "<ID_OR_GLOB>"` (for example `rule = "ap_health.uplink_speed_below_max"` or `rule = "governance.tx_power_*"`; unknown rule patterns fail at load) so a note or acceptance never spills onto unrelated CPU, thermal, or RF rules on that same device. Remember that `accepted = true` silences *every* finding of that rule on that subject from the exit code — for value-sensitive or multi-condition rules (`uplink_speed_below_max` where a `1000 Mbps` switch ceiling could later degrade to `100 Mbps`, or `mesh_backhaul_degraded` which also checks low SNR), prefer a `text`-only note unless you intend all findings of that rule on that subject to stop counting. Accepted findings still print in full, marked `accepted by you — reported, not counted`.

This is the section with the most leverage and the least machinery. A tool with no model of your intent cannot distinguish *misconfigured* from *configured differently on purpose*. This section is that model. `accepted = true` means findings about the subject inform without nagging: severity is still shown, but it stops driving the exit code.

## Provenance

Every snapshot records, in its own `drift_basis`, the ruleset fingerprint **and the actual patterns in force** — not a count of them. A snapshot read years from now, with no code available, still explains which rules produced its drift hash. That is also why a drift hash computed under one ruleset is not comparable to one computed under another, and why the artifact tells you which was which instead of leaving you to guess.
