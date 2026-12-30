# Operations: collecting, scheduling, and maintaining the store

How to connect `uniscope` to a controller, schedule collection, check collector health, and maintain the local store. Command output formats live in [`commands.md`](commands.md); ruleset and config file options live in [`config.md`](config.md).

## Credentials and controller setup

```sh
read -rs UNIFI_API_KEY && export UNIFI_API_KEY
uniscope config init --controller https://192.168.1.1
uniscope doctor --controller
```

- **Where the key is read:** `UNIFI_API_KEY`, or on macOS the Keychain entry `unifly` with account `<profile>/api-key` (default profile `default`). Keys are never stored in `config.toml`.
- **Recommended least-privilege key (`View Only` local account):** Both `View Only` and Network-admin local keys work seamlessly — `uniscope` runs the same capture scrubbing on both, while a `View Only` key also has UniFi strip Wi-Fi passphrases, SSH passwords, device adoption/mesh keys, and `super_*` settings server-side before bytes leave the console (Measured on Network `11.1.65`). Because UniFi blocks both `View` and `Network: Full` accounts without `Management & People` access from opening the *Integrations* page, mint a local `View Only` key in four steps:
  1. Create a dedicated **Local Account Only** user temporarily set to **`Admin Privileges: Full`**.
  2. Sign in as that user (for example, in a private browser window) and create a key under *Integrations → Create New API Key* (cloud keys from `unifi.ui.com` target `api.ui.com` and are rejected by local consoles).
  3. Sign back in as Owner and immediately switch that account to **`Custom` → `Management & People: None`, `Network: View`**.
  4. Verify with `uniscope doctor --controller`.
  *(If you rotate an existing store from an admin key to `View Only`, expect a one-time `diff` dropping three controller-internal device fields — `x_aes_gcm`, `x_has_ssh_hostkey`, `x_ssh_hostkey_fingerprint` — plus a one-time `get_setting` source-row note as `super_*` rows drop; snapshots stabilize immediately after.)*
- **Why classic/v2 reads instead of the official Integration API?** Ubiquiti's official Integration API omits most of the telemetry `uniscope` measures — client signal/noise/PHY rates/retries, per-radio channel utilization, neighbor scans, WAN latency/loss, optimizer settings, and the system/admin event logs. `uniscope` uses official Integration site discovery only as an automatic fallback when classic site discovery rejects a key (`HTTP 401`/`403`), then reads the controller's site-scoped classic and v2 read surfaces.
- **TLS and controller defaults:** `https://` and certificate verification are required unless `--allow-insecure-http` or `--tls-insecure` is passed. Because most consoles ship a self-signed certificate, either trust the console's certificate in your OS trust store or opt in to `--tls-insecure` (knowing an active network attacker could intercept the key). Controller URL, platform (`unifi-os` default; `classic` for self-hosted controllers), timeout, profile, TLS mode, and default site can be saved under `[controller]` in `config.toml`; `[controller].tls_insecure = true` applies only when using `[controller].url`.

## `collect`: recording state and events

```sh
uniscope collect --snapshot --events
```

| Flag | Records |
|---|---|
| `--snapshot` | Current controller state: devices, radios, clients, WLANs, networks, neighbors, WAN health, optimizer settings, and hourly report buckets |
| `--events` | Incremental system-log events since the last cursor, plus the admin and device detail feeds `diff` uses for attribution |
| `--backfill` | Only those admin and device detail feeds (`--events` already includes them) |
| `--client-events <MAC>` | One client's connection and roaming history on demand |

Every other command runs offline against the local data directory (`--data-dir`, else `$XDG_DATA_HOME/uniscope`, `~/.local/share/uniscope` on Linux and macOS, or `%LOCALAPPDATA%\uniscope` on Windows).

### Recording guarantees

- **Partial failures are explicit:** If an endpoint fails, the snapshot still writes and records that endpoint's failure rather than skipping it or inventing defaults.
- **Event gaps are explicit:** If the controller's ring buffer rolls past the last sync cursor, `collect` writes a `Gap` marker into the event log so an unobserved interval is never treated as quiet.
- **Run tracking:** Once a run learns its site (from the controller, `--site` matching an existing log, or a single logged site on disk), its outcome is appended to `collector_runs.jsonl` for `doctor` to audit. Runs rejected for bad CLI flags or invalid config are not recorded.

### Why schedule `collect` instead of polling on demand

A one-shot `collect --snapshot --events` captures current settings and whatever recent events remain in the controller's buffer, but scheduled collection is required for four things the controller does not retain:

- **Overwritten config & silent drift:** Firmware updates, nightly optimizers (`radio_ai`), and unlogged edits overwrite settings in place; consecutive snapshots let `diff` and `history` bracket what changed (except round-trips that revert entirely between two snapshots).
- **Ephemeral RF, client, and port readings:** Per-radio non-self airtime and retries, client PHY rates and retry shares, VAP anomalies, port link drops and error counters, CPU, and WAN probe latency are overwritten continuously — and when controller hourly reports return `0` rows (Network `11.x`), sustained rules rely on collected snapshots.
- **Bounded event buffers:** Syncing `--events` every 15 minutes preserves history in local monthly `.jsonl.zst` archives before events age off the controller.
- **Pre-committed grading:** `predict` and `grade` need baseline dispersion before a change and post-change samples across a meaningful window (typically 24h for RF edits).

## Scheduling

`uniscope` has no daemon. Schedule `collect` with `cron`, `launchd`, a `systemd` timer, or Task Scheduler:

```cron
0 * * * *     /usr/local/bin/uniscope collect --snapshot
*/15 * * * *  /usr/local/bin/uniscope collect --events
```

- **Environment in detached jobs:** Scheduled jobs do not inherit your shell's `PATH` or `UNIFI_API_KEY`, and macOS Keychain may be locked when detached. Use the absolute binary path (`command -v uniscope`) and source `UNIFI_API_KEY` from a `0600` environment file or wrapper script rather than inline crontab args.
- **Sampling resolution:** Snapshot cadence sets the shortest drift window you can see; `check` reports the longest gap between snapshots so blind spots stay visible.

### macOS Local Network permission

On macOS 15+, background schedulers (`cron` and `launchd` user agents) require *System Settings → Privacy & Security → Local Network* permission to reach LAN controllers, otherwise connections fail with `No route to host` even when interactive Terminal runs succeed (see Apple [TN3179](https://developer.apple.com/documentation/technotes/tn3179-understanding-local-network-privacy)).

- **Release & Homebrew binaries** are ad hoc signed with the fixed identifier `io.github.igrigorik.uniscope` so the permission persists across upgrades; run `uniscope doctor` after upgrading to confirm scheduled runs stayed healthy.
- **Local `cargo` builds** get a fresh linker identifier per build and may exit before macOS displays a prompt. Re-sign local builds with the fixed identifier and enable the toggle once in System Settings:

```sh
codesign --force --sign - --identifier io.github.igrigorik.uniscope "$(command -v uniscope)"
```

## `doctor`: checking tool and collector health

Run `doctor` after setting up a schedule, after upgrading, and before trusting an analysis — if background collection has been failing, the log is older than it looks.

```console
$ uniscope doctor
uniscope doctor (v1.1.0)
  [OK]   config       546313d6a6ce (embedded default)
  [OK]   credentials  available (env, profile=default)
  [OK]   log          site default: 4 snapshot(s), newest 2026-09-01T05-00-00Z (0 snapshot anomaly(s), stored all events: 2026-08-31T20-15-00Z .. 2026-09-01T03-30-00Z, 0 gap(s), last polled: 2026-09-01T05-15-00Z)
  [OK]   collector    site default: last run ok at 2026-09-01T05:15:00Z (events); none of the last 17 run(s) failed
```

| Check | What it reports |
|---|---|
| `config` | Whether `config.toml` loads, and the active ruleset fingerprint (`(embedded default)` when no overlay exists) |
| `credentials` | Whether an API key is resolvable and from which source (the key itself is never printed) |
| `log` | Snapshot count, newest timestamp, store anomalies, schema/scrub migration status, and event-stream span (pass `--site` on multi-site stores) |
| `collector` | Whether recent `collect` runs succeeded per mode (`snapshot`, `events`), or when failures started and why |
| `controller` | Live reachability, site-discovery, and (on fallback) classic-read check — runs **only** when `--controller` or `UNIFI_CONTROLLER` is passed |

`doctor` exits `0` when no check is `[FAIL]` and `1` otherwise. Bare `uniscope doctor` is strictly offline even when `[controller].url` is configured.

## Store lifecycle: on-disk privacy, `migrate`, and `prune`

Each site under the data directory has its own subdirectory (`0700` dirs / `0600` files on Unix; unencrypted) holding `.json.zst` snapshots, active and archived event logs, `ledger.jsonl`, `collector_runs.jsonl`, and `store.json`.

Capture scrubbing strips known credentials (`x_*` secrets, passwords/PSKs/tokens, VPN private keys/configs, plus `[capture].scrub` globs) before data hits disk. Scrubbed stores still contain MACs, SSIDs, hostnames, IPs, and any unfamiliar vendor field not matched by `[capture]` — never share raw store files, and only rewrite or delete them through `migrate` and `prune --apply`.

### Store upgrades and `migrate`

Run `uniscope doctor` after upgrading `uniscope` or adding `[capture].scrub` patterns:

- **Unattended collection keeps running:** Scheduled `collect` jobs continue writing clean artifacts in the current schema so upgrades do not cause telemetry blackouts.
- **Schema cutovers (`[FAIL]` in `doctor`):** Read verbs refuse until `uniscope migrate` upgrades historical files.
- **Scrub-policy updates (`[WARN]` in `doctor`):** Projection-based commands (`diff`, `history`, `predict`) hide newly matched fields immediately; `uniscope migrate` purges them from historical files on disk.

```sh
uniscope migrate --dry-run          # preview rewrites and withheld paths without modifying files
uniscope migrate                    # stage, verify, and swap rewritten store files under site lock
```

`migrate` verifies every rewritten snapshot and `.jsonl.zst` archive before swapping and preserves `ledger.jsonl` and sync cursors. Copy-on-write filesystem snapshots (APFS/ZFS), Time Machine, and external backups retain prior bytes; rotate any credential that may have been captured in older copies.

### Retention and `prune`

`collect` never deletes data; once the event cursor advances 48 hours into a new UTC month, `collect --events` compresses the prior month into `events/archive/YYYY-MM.jsonl.zst`. Use `uniscope prune` to bound disk usage:

```sh
uniscope prune                      # dry-run preview using [retention] defaults (365d)
uniscope prune --older-than 90d     # preview a custom age horizon
uniscope prune --apply              # delete eligible snapshots and closed monthly archives
uniscope prune --keep-transitions --apply
```

- **Log-anchored clock:** Cutoffs are measured against the newest readable clocked snapshot rather than the host wall clock, so a bad system clock cannot wipe history.
- **Safety floors:** `prune` always keeps at least the two newest readable clocked snapshots, leaves active `events/all.jsonl` and any corrupt/unverified files untouched, and protects snapshots needed by `ledger.jsonl` predictions unless `--allow-ledger-loss` is passed.

## Exporting to OpenTelemetry and dashboards

`uniscope` has no outbound push path. To ship findings, metrics, or events to Prometheus, Grafana, OpenObserve, Honeycomb, or Datadog, pair the local CLI/store with an external collector:

| Goal | Tool | Notes |
|---|---|---|
| Continuous UniFi hardware dashboards | [`unpoller`](https://unpoller.com/) | Purpose-built Prometheus/InfluxDB/Loki/Grafana poller for UniFi controllers |
| `uniscope` findings, gauges, collector health, and events → OTLP | [Vector](https://vector.dev/) | `exec` + `file` → `opentelemetry` sink; handles `check`/`doctor` exit code `1`, batching, and retries (starter config: `contrib/otel/vector.yaml`) |
| Metrics-only snapshot gauges → OTLP | [Telegraf](https://www.influxdata.com/time-series-platform/telegraf/) | `inputs.exec` + `json_v2` → `outputs.opentelemetry` on `inspect all --json` (`inputs.exec` treats exit `1` as an error, so use Vector for `check`/`doctor`; starter config: `contrib/otel/telegraf.conf`) |
| Event-log tailing → OTLP | OpenTelemetry Collector (`otelcol-contrib`) | `receivers.filelog` on `events/all.jsonl`, or poll `uniscope inspect events --after-ms <MS> --json` |

## Compatibility

Targets UniFi OS consoles running UniFi Network `10.1+` (`--platform classic` supports self-hosted controller paths). On Network `11.x`, where legacy hourly report endpoints return `0` rows, `check` notes their absence and evaluates snapshot-sampled series automatically.
