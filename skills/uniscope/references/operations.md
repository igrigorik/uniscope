# Operations: collecting, scheduling, and checking on the tool

How the log gets built and how to tell when it has stopped. What the other commands print is in [`commands.md`](commands.md); the ruleset file is in [`config.md`](config.md).

## `doctor`: is the tool itself healthy?

```console
$ uniscope doctor
uniscope doctor (v1.0.0)
  [OK]   config       546313d6a6ce (embedded default)
  [OK]   credentials  available (env, profile=default)
  [OK]   log          site default: 4 snapshot(s), newest 2026-09-01T05-00-00Z (0 snapshot anomaly(s), stored all events: 2026-08-31T20-15-00Z .. 2026-09-01T03-30-00Z, 0 gap(s), last polled: 2026-09-01T05-15-00Z)
  [OK]   collector    site default: last run ok at 2026-09-01T05:15:00Z (events); none of the last 17 run(s) failed
```

| Check | What it reports |
|---|---|
| `config` | Whether the ruleset loads, and the fingerprint of the one in force. `(embedded default)` means no overlay file was found |
| `credentials` | Whether an API key is available, and from where. The key is never printed |
| `log` | For one site: its snapshot count and newest snapshot, anomalies found in the store, and how far the event log reaches. With several sites and no `--site`, it warns and lists their names instead |
| `collector` | For the same site: whether recent `collect` runs succeeded. If they have been failing it says since when, for which mode, and the last error. Under `--json`, `details.modes` reports each recorded mode (`snapshot`, `events`, etc.) independently even when healthy. With several sites and no `--site` this check is left out, so name the site |
| `controller` | Only when `--controller` (with an explicit URL, or bare `--controller` to use `[controller].url` from `config.toml`) or `UNIFI_CONTROLLER` is given: whether it answers and the key can list sites |

Each line is `[OK]`, `[WARN]` or `[FAIL]`. `doctor` exits `0` when nothing failed and `1` otherwise. It reads the local log, and contacts nothing unless `--controller` or `UNIFI_CONTROLLER` is given (even when `[controller].url` is set in `config.toml`).

A scheduled job fails where nobody is looking. Run `doctor` after setting up a schedule, after every upgrade, and before trusting an analysis: if collection has been failing, the log is older than it looks.

## `collect`: the one command that reads the controller

```sh
uniscope collect --controller https://192.168.1.1 --snapshot --events
```

| Flag | Records |
|---|---|
| `--snapshot` | The controller's current state: devices, clients, WLAN configuration, neighbors, health, the hourly reports |
| `--events` | The event log since the last sync, and the detailed admin and device records that `diff` uses to decide whether a change was logged |
| `--backfill` | Only those detailed records. `--events` already includes them |
| `--client-events <MAC>` | One client's connection and roaming log, on demand |

`collect` needs a UniFi API key, read from `UNIFI_API_KEY` or on macOS from the Keychain entry `unifly` with account `<profile>/api-key` (default profile `default`). On UniFi OS, API keys inherit their creator's role and `View Only` accounts cannot open the Integrations UI to mint keys, so protect the key according to the role of the account that minted it. Controller URL, platform, timeout, profile, TLS mode and default site can be saved once under `[controller]` in `config.toml` (`uniscope config init --controller https://192.168.1.1`); CLI flags and `UNIFI_CONTROLLER` override them, and `[controller].tls_insecure = true` applies only when using `[controller].url`.

`https://` is required unless `--allow-insecure-http` is given. Certificates are verified unless `--tls-insecure` is given (or `[controller].tls_insecure = true` is set for `[controller].url`); most consoles ship a self-signed certificate, so that setting is common, and it means anyone who can intercept the connection can read the key. `--platform classic` supports the self-hosted controller path layout (fixture-tested; primary target is UniFi OS `10.1+`).

Every other command works offline, from the data directory. `--data-dir` names it. Otherwise it is `$XDG_DATA_HOME/uniscope` when that variable is set, else `~/.local/share/uniscope` on Linux and macOS, and on Windows `%LOCALAPPDATA%\uniscope` (or `%USERPROFILE%\.local\share\uniscope` when `LOCALAPPDATA` is not set).

What `collect` guarantees about the record:

- An endpoint that fails or does not answer is recorded as failed in the snapshot. It is not skipped, and not filled in.
- If the controller has already discarded events older than the point the last sync reached, `collect` writes a gap marker into the event log. A window that contains a gap is never reported as quiet.
- A run that learns its site from the controller is appended to that site's run record, which `doctor` reads, whether it then succeeds or fails. A run that fails before that (no API key, no connection) is recorded only when the site can be told without the controller: `--site` names one that already has a log, or exactly one site has a log. A run refused for a bad flag or a ruleset that does not parse is not recorded. So a clean record shows that the recorded runs succeeded, not that every scheduled run got that far.

### What ongoing `collect` unlocks that controller backfill cannot

Running `collect --snapshot --events` once on Day 0 captures **current topology and configuration predicates** plus whatever transitions still sit inside the controller's rolling event buffer. Ongoing scheduled collection is required for four things the controller never retains or backfills:

- **In-place overwritten configuration & silent drift:** The controller stores only current settings — firmware upgrades, nightly channel optimizers (`radio_ai`), and unlogged changes overwrite state in place with no before/after diff (though a round-trip *entirely between* two snapshots remains invisible to snapshot diff as well). Consecutive snapshots (`2+` as an earliest floor for `diff`, `history`, `port_speed_renegotiated`, `port_errors_or_flaps_climbing`, `device_reboot_observed`, and multi-AP `client_alternate_ap_observed`) catch inter-snapshot transitions.
- **Overwritten live RF, client, and port readings:** Undocumented-window per-radio `airtime_not_self` and retry averages, per-client retry shares, and instantaneous client PHY rates, VAP anomaly counters, device CPU, and WAN echo latency are overwritten continuously — and on UniFi Network 11.x where the controller's hourly aggregate tables return `0` rows, sustained longitudinal rules (requiring at least `6` usable subject observations for radio airtime/retries and VAP anomalies, `8` for client retries and low-PHY-rate concentration, and `12` for self-relative CPU) rely on collected snapshots.
- **Rolling event retention & gap proof:** The controller's event log is a bounded ring buffer; streaming `--events` every 15 minutes preserves history in local monthly `.jsonl.zst` archives and records explicit `Gap` markers if collection ever pauses past the controller's buffer.
- **Independent longitudinal grading:** `predict` and `grade` require post-commitment observations up to `--by` (`min_samples` met) — plus pre-change dispersion and snapshot-diff claim verification when testing a controller setting edit (ideally over `24+` hourly snapshots so diurnal swings do not masquerade as an effect).

## Scheduling

There is no daemon and no built-in scheduler. Point `cron`, `launchd`, a `systemd` timer or Task Scheduler at `collect`:

```cron
# Hourly state snapshots, and an event sync every 15 minutes
0 * * * *     /usr/local/bin/uniscope collect --controller https://192.168.1.1 --snapshot
*/15 * * * *  /usr/local/bin/uniscope collect --controller https://192.168.1.1 --events
```

A scheduled job does not inherit an interactive shell's `PATH` or `UNIFI_API_KEY`, and the macOS Keychain may be locked for a detached job. Use the absolute path from `command -v uniscope`, and pass the key through a protected wrapper or environment file, not inline in the crontab.

How often to collect is a choice about resolution. A setting that changes and changes back between two snapshots leaves no trace in them, and `check` prints the longest interval between snapshots for that reason.

## macOS: a scheduled job needs the Local Network permission

Since macOS 15 a program must be allowed under *System Settings → Privacy & Security → Local Network* before it can reach a device on your LAN. Apple's [TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy) lists what is allowed without asking: command-line tools run from Terminal or over SSH, `launchd` daemons, and anything running as root. It says `launchd` agents are not exempt. Measured on macOS: a job started by `cron` is not exempt either — a command that worked from a terminal failed under `cron` with `No route to host`.

The same note says the permission tracks a program by its code signature, and that signing with an Apple-issued identity is what makes that tracking reliable. Release binaries do not have one: they are ad hoc signed with one fixed identifier, `io.github.igrigorik.uniscope`. Measured on macOS, the permission follows that identifier: rebuilt binaries signed with an already-allowed identifier kept working, both when the file was replaced in place and when the scheduled path was a symlink repointed elsewhere (as a Homebrew upgrade does), whereas a build signed with a different identifier was refused. This behaviour is empirical rather than guaranteed by Apple.

- The fixed identifier lets upgrades preserve the permission; run `uniscope doctor` after upgrading to confirm scheduled collection stayed green.
- A binary built locally with `cargo` gets a per-build linker identifier. Apple's note says macOS can fail to show the permission alert to a process that exits quickly, so do not wait for a prompt — re-sign after building from source with the command below, then allow it once in that list:

```sh
codesign --force --sign - --identifier io.github.igrigorik.uniscope "$(command -v uniscope)"
```

When `collect` fails on macOS with `No route to host`, it prints a hint naming this permission.

## What is on disk

Under the data directory, each site has its own directory holding compressed snapshots, the event log, the prediction ledger, `store.json` (schema and scrub-policy stamp), and the record of collection runs. On Unix a site's directory and everything in it is created readable by its owner only. The store is not encrypted.

Capture scrubbing strips known credential fields (`x_passphrase`, device adoption/mesh keys, VPN private configs, plus `[capture].scrub` patterns) before writing to disk, while keeping RF telemetry and configuration structure intact. Even scrubbed captures contain MAC addresses, SSIDs, hostnames, IPs, and any unfamiliar vendor field not matched by `[capture]`. Never share raw store archives, and review reports before publishing.

Read the store with the commands rather than opening archives by hand; only explicit `uniscope migrate` and `uniscope prune --apply` rewrite or remove existing store artifacts.

### Store upgrades and `migrate`

Keep `uniscope` updated and run `uniscope doctor` after upgrading or editing `[capture].scrub` in `config.toml`:

- Scheduled `collect` jobs keep recording clean artifacts under the current schema so unattended upgrades never drop RF history.
- On a breaking schema upgrade, `uniscope doctor` reports `[FAIL]` and read verbs refuse until you run `uniscope migrate`. On a `[capture].scrub` or minor scrub-policy update, projection-based commands (`diff`, `history`, `predict`) hide newly matched fields immediately while `doctor` reports `[WARN]` until `migrate` purges historical bytes from disk.

```sh
uniscope migrate --dry-run          # preview rewrites and withheld paths without modifying files
uniscope migrate                    # upgrade and scrub all sites under --data-dir under site lock
```

`migrate` stages and verifies every rewritten snapshot and `.jsonl.zst` event archive before swapping under the site lock, preserving `ledger.jsonl` predictions and sync cursors. Filesystem snapshots (APFS/ZFS), Time Machine, and external backups retain prior bytes; rotate any credential that may have been captured in older copies.

### Retention and `prune`

`collect` never deletes old snapshots or events. Once the event cursor advances at least 48 hours into a new UTC month, `collect --events` losslessly compresses the closed prior month's events into `events/archive/YYYY-MM.jsonl.zst` while keeping `Gap` and crash-evidence lines in `events/all.jsonl` (read transparently by `check` and `diff`). To bound local disk usage explicitly, run `uniscope prune`:

```sh
uniscope prune                      # dry-run preview using [retention] defaults (365d)
uniscope prune --older-than 90d     # preview a custom horizon for snapshots and event archives
uniscope prune --apply              # delete eligible artifacts under the site lock
uniscope prune --keep-transitions --apply
```

`prune` anchors its age cutoffs on the newest readable clocked snapshot rather than the host wall clock (so a clock jump cannot wipe a log), always keeps at least the two newest readable clocked snapshots, verifies candidate archives on disk so corrupt/clockless/temp-file evidence stays untouched, removes only monthly event archives whose entire UTC month precedes the cutoff (leaving active `events/all.jsonl` intact), and protects snapshots inside `ledger.jsonl` prediction windows unless `--allow-ledger-loss` is passed. Set `[retention]` in `config.toml` if you want default horizons other than `365d`.

## Exporting to OpenTelemetry and dashboards

`uniscope` has no outbound push path — its network surface is closed to read-only controller fetches. If you want continuous dashboards or OpenTelemetry (OTLP) export into OpenObserve, Grafana, Honeycomb, Datadog, or an existing collector, pair `uniscope` with an off-the-shelf observability agent (just as mutations belong to the Console UI, Terraform, or `unifi-mcp`):

| Goal | Recommended tool | Notes |
|---|---|---|
| Continuous UniFi hardware dashboards | [`unpoller`](https://unpoller.com/) | Purpose-built for Prometheus, InfluxDB, Loki, and Grafana dashboards directly from UniFi |
| Shipping `uniscope` findings, snapshot gauges, collector health, and events to OTLP | [Vector](https://vector.dev/) | Single binary (`exec` + `file` → `opentelemetry` sink); handles `check`/`doctor` exit code `1`, TLS, auth headers, batching, and retries (Measured on Vector `0.63.0`) |
| Metrics-only snapshot export to OTLP | [Telegraf](https://www.influxdata.com/time-series-platform/telegraf/) | `inputs.exec` + `json_v2` → `outputs.opentelemetry` on `inspect all --json` (Measured on Telegraf `1.40.4`; `inputs.exec` treats exit `1` as an error, so use Vector if you also want `check` or `doctor`) |
| Event-log forwarding only | OpenTelemetry Collector (`otelcol-contrib`) | `receivers.filelog` over `events/all.jsonl` (or poll `uniscope inspect events --after-ms <MS> --json` for rendered messages and rolled `.jsonl.zst` archives) |

Best-effort starter configs live in the repository under `contrib/otel/vector.yaml` (OTLP/HTTP metrics + logs, verified on Vector `0.63.0`) and `contrib/otel/telegraf.conf` (metrics-only snapshot export, verified on Telegraf `1.40.4`). Credentials are already stripped before storage under `[capture]`; add any extra site-specific redaction in `[capture].scrub` or your collector pipeline before shipping off-host.

## Compatibility

UniFi only (`10.1+` on UniFi OS; verified on Network `10.5.67` through `11.1.61`). On Network `11.x` where hourly report endpoints return success with no rows, `check` says so and uses rules that sample from snapshots instead.
