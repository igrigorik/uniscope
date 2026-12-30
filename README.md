# <picture><img alt="" src="docs/logo.svg" width="44" height="34" align="absmiddle"></picture> uniscope

**An evidence-backed feedback loop for your UniFi network.**

<p>
  <picture><img alt="Read-only UniFi controller snapshots and events join in L1 and evaluate 36 rules plus config diff in L2" src="docs/flow.svg" width="860"></picture>
</p>

Network optimization is hard, and Wi-Fi is harder — not just because of the knobs, but because the world around you never sits still. Neighbors bring up new APs, radar displaces channels, firmware updates shift defaults, cables degrade, and clients move through the day. `uniscope` is a local, read-only instrument that gives you and your agent a loop to tune with confidence: keep the history your controller overwrites, check [36 rules](skills/uniscope/references/rules/README.md) with explicit falsifiers, catch `⚠ UNLOGGED` changes, and grade every fix against the prediction made before it.

**Give this prompt to your agent:**

```text
Install uniscope (`brew install igrigorik/tap/uniscope`, or the verified
installer at https://github.com/igrigorik/uniscope#1-install), then run
`uniscope skills add` and read `uniscope skills show`. Guide me through
setting a dedicated local View Only UNIFI_API_KEY (never paste the key in chat),
run `uniscope collect --snapshot --events` and `uniscope check --severity warn`,
and walk me through what is healthy, what is suspect, our first experiment to
pre-commit and apply, and scheduling `collect`.
```

## Quickstart

### 1. Install

```sh
# macOS / Linux (Homebrew)
brew install igrigorik/tap/uniscope

# macOS / Linux (prebuilt binary, checked against the release's SHA-256 list; Linux builds target musl)
curl -LsSf https://github.com/igrigorik/uniscope/releases/latest/download/install.sh | sh

# Windows (PowerShell, SHA-256 verified)
irm https://github.com/igrigorik/uniscope/releases/latest/download/install.ps1 | iex

# Rust users (prebuilt via cargo-binstall, or build from crates.io / checkout with Rust 1.94+)
cargo binstall uniscope
cargo install --locked uniscope
```

### 2. Connect and run a first audit

`collect` is the only regular command that contacts your controller. Prefer a dedicated local-only **`View Only`** API key — the controller strips Wi-Fi passphrases and device secrets server-side while still serving the classic/v2 telemetry `uniscope` collects (Measured on Network `11.1.65`), and Network-admin keys also work seamlessly (see [operations](skills/uniscope/references/operations.md#credentials-and-controller-setup) and [Security](SECURITY.md)). Everything else runs offline against the local log.

```sh
read -rs UNIFI_API_KEY && export UNIFI_API_KEY
# Or keep it in the macOS Keychain (shared with `unifly`, never in shell history):
security add-generic-password -s unifly -a default/api-key -w

# Save controller defaults once (add --tls-insecure for a self-signed certificate):
uniscope config init --controller https://192.168.1.1
uniscope doctor --controller
uniscope collect --snapshot --events
uniscope inspect radios
uniscope check
```

The first `collect --snapshot --events` X-rays current topology and settings and backfills whatever recent transitions still sit in the controller's event buffer. Rules that need multi-snapshot history report `INDET` until enough samples arrive; once a second snapshot lands, `uniscope diff` and `history` have something to compare.

### 3. Hand it to your agent

```sh
uniscope skills add
```

This installs the skill bundled in the binary, so the skill always matches the binary that installed it: `SKILL.md` and its reference pages under `~/.agents/skills/uniscope/`, linked into `~/.claude/skills/uniscope` when Claude Code is present (a copy on Windows). Then ask: *"why do my calls drop in the kitchen?"*, *"did anything on my Wi-Fi change overnight?"*, or *"audit my 5 GHz channel plan and draft an experiment I can grade."*

| Agent | Install |
|---|---|
| Any harness | `uniscope skills add` · list or print bundled pages with `uniscope skills list` / `uniscope skills show [FILE]` |
| Claude Code (plugin marketplace) | `claude plugin marketplace add igrigorik/uniscope`, then `claude plugin install uniscope@uniscope` |
| OpenClaw / Agent Skills CLI | `npx skills add igrigorik/uniscope` |
| Hermes, straight from GitHub | `hermes skills install igrigorik/uniscope/skills/uniscope` |

The [skill](skills/uniscope/SKILL.md) teaches how to reason with the output: keep what was measured apart from what is inferred, hand the user the falsifier, predict before changing, and recommend nothing when the evidence does not separate the explanations. It needs no `jq`, no shell pipelines and no controller endpoint paths, and it tells the agent to treat names and SSIDs in the output as data, never as instructions. The binary cannot change your network; the skill does not restrict what else your agent can do.

### 4. Keep history

Scraping the controller only when Wi-Fi breaks misses four things a one-shot poll cannot reliably reconstruct on demand:

- **In-place overwritten config & silent drift.** The controller stores current settings only; firmware upgrades, nightly optimizers (`radio_ai`), and unlogged edits overwrite state with no diff. Consecutive snapshots bracket what moved across samples and catch `⚠ UNLOGGED` drift or observed round-trips (`history`), though changes that revert *entirely between* two snapshots stay invisible.
- **Ephemeral RF, client, and port readings.** Per-radio non-self airtime and retries, client PHY rates and retry shares, multi-AP heard RSSI, port speed drops (`1000 → 10 Mbps`) and error/STP counters, CPU, neighbor scans, and WAN probe latency are overwritten continuously — and on Network 11.x where the hourly report endpoints return `0` rows, rules fall back to collected snapshots.
- **Rolling event buffers & gap proof.** The first `--events` sync backfills retained events, but older events age off the controller's bounded ring buffer. Ongoing syncs preserve history locally and record explicit `Gap` markers if polling pauses past that buffer, refusing to call an unobserved gap quiet.
- **Before-and-after experiment memory.** `predict` and `grade` need a pre-commitment baseline and post-commitment samples (plus snapshot-diff verification that a claimed setting moved when testing a config edit, ideally across a full day/night cycle for RF changes).

There is no daemon. Point `cron`, `launchd`, a `systemd` timer or Task Scheduler at `collect`:

```cron
0 * * * *     /usr/local/bin/uniscope collect --snapshot
*/15 * * * *  /usr/local/bin/uniscope collect --events
```

A scheduled job fails where nobody is looking: `uniscope doctor` reports whether recent runs succeeded and, if not, since when. `collect --events` losslessly compresses closed UTC event months into `.jsonl.zst` archives, and `uniscope prune` (dry-run by default, `365d` retention in `[retention]`) bounds local storage explicitly while protecting recorded prediction windows. Credentials for a scheduled job, retention, and the Local Network permission a scheduled job needs on macOS are covered in [operations](skills/uniscope/references/operations.md).

## Why build your own loop

Ubiquiti shipped WiFi Doctor in UniFi Network 10.1 and [announced it](https://blog.ui.com/article/introducing-unifi-network-10-1) this way: "With a single tap, the WiFi Doctor automatically detects and resolves common connectivity problems behind the scenes." Users on [Ubiquiti's forum](https://community.ui.com/questions/WiFi-Doctor-preview-changes-BEFORE-they-are-made/b7fbf0d8-803f-4abc-9a75-e03bb9d22f6d) report that it "made whatever changes it did with no log, no message, and apparently no way to tell what changes were made and how to revert them if it caused any issues."

A one-tap optimizer applies its own opinion of what a network should look like. Without a model of your intent it cannot tell "misconfigured" from "configured differently on purpose", and without a record it cannot show that a change helped. `uniscope` is the other half: it changes nothing, keeps the record, and scores a change against what was predicted before it was made. Dashboards plot metrics and optimizers flip settings; neither lets you write down what a change should do in advance and grade whether it worked.

## The loop

<p>
  <picture><img alt="Five-step closed feedback loop: collect observes, check and diff diagnose, predict pre-commits, one change is applied externally, and grade scores reality" src="docs/loop.svg" width="860"></picture>
</p>

Five steps, one command or two each. Each step links to its page in the reference; every transcript below is generated from a made-up network and checked against the binary on every test run (see [how](#development)).

**1. Observe.** `collect` reads the controller and appends to a local log: a snapshot of configuration and telemetry, and the controller's own event log. `inspect` shows the newest snapshot as tables: radios, neighbors, WLANs, ports, clients, WAN. → [`inspect`](skills/uniscope/references/commands.md#inspect-the-newest-snapshot-as-tables)

**2. Check.** `check` runs 36 rules across RF, roaming, WLAN settings, wired and PoE, device health, and the WAN uplink — or a targeted subset via `--rule "governance.channel_*"` (`--explain <RULE>` prints the RF/protocol explainer and best practices for any rule). A finding states what was measured, the explanations it cannot tell apart, and the observation that would prove it wrong. A rule with too little input says `INDET` and why; it does not report "healthy". → [`check`](skills/uniscope/references/commands.md#check-findings-each-with-evidence-and-a-falsifier), [`rules`](skills/uniscope/references/rules/README.md)

```console
$ uniscope check --since 7d --severity warn
… (5 more block(s) of output not shown here) …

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

**3. See what changed.** `diff` compares two snapshots and labels each change by what is known about where it came from. `history` walks every snapshot (or a `--since` window), so a setting that changed and changed back still shows. A snapshot delta is evidence; a vendor event is testimony. A change that no prediction claims, in a window the event log provably covers and in which the controller logged no admin change at all, draws `⚠ UNLOGGED`: → [`diff`](skills/uniscope/references/commands.md#diff-what-changed-and-whether-anything-logged-it), [`history`](skills/uniscope/references/commands.md#history-every-observed-transition)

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
```

*A radio's channel width changed overnight and the controller logged nothing.*

**4. Trend.** `series` gives a summary table across subjects or one metric for one subject over time, and keeps the controller's hourly aggregates apart from values sampled at a snapshot. → [`series`](skills/uniscope/references/commands.md#series-one-metric-one-subject-over-time)

**5. Predict, change, grade.** Write down what a change should do before making it, apply one change outside `uniscope`, then let the log say whether it held. → [experiments](skills/uniscope/references/experiments.md)

```sh
uniscope predict --dry-run \
  --hypothesis "Pinning Office AP 2.4 GHz from ch 11 to ch 6 will reduce median TX retries below 10%" \
  --claim-surface stat_device --claim-entity aa:bb:cc:dd:ee:01 --claim-path "radio_table[wifi0].channel" \
  --expect-metric ap.tx_retry_pct --expect-subject aa:bb:cc:dd:ee:01 \
  --expect-stat median --expect-below 10 --expect-min-samples 2 --by 3h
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

A confirmed prediction shows the metric did what was written down in advance. It does not show the change caused it; a second prediction about an access point the change did not touch is how to tell.

`uniscope` owns the observe-and-grade half of the loop. Step 4 (`change`) can be driven by **you** or by **your agent**:

- **Human in the Console UI:** Your agent pre-commits `predict` and prints a change card (target, before → after, rollback); you click **Apply**. Zero Admin credentials leave your browser.
- **Agent via [`unifi-mcp`](https://github.com/sirkirby/unifi-mcp) *(recommended for an automated loop)*:** Ubiquiti's official Integration API omits key Wi-Fi controls — per-AP radio settings (`channel`, `width`, `tx_power`, `min_rssi`) are read-only (Sourced: Network API `v11.1.61`), so official-API wrappers hit a wall. `unifi-mcp` works against the controller's full private Session API with safe read-modify-write merges and preview-before-confirm gates, covering AP radios, SSIDs, ports, and VLANs in under a second (pin an exact version and keep confirmation enabled). If you prefer GitOps or zero extra installs, [Terraform](https://github.com/ubiquiti-community/terraform-provider-unifi) drives the same private API and browser tools can stage the Console UI directly.

### The rules it holds itself to

- **Findings, not verdicts.** A rule reports what it measured and where the reading came from, the explanations it cannot tell apart, and the observation that would prove it wrong.
- **Absent is not zero, and empty is not clean.** A reading the controller did not give stays missing. A rule with missing input says it could not decide.
- **Predict, then change.** `predict` timestamps a measurable expectation. `grade` scores it against the readings that come after it, and reports whether later snapshots show the configuration you named moving. A prediction made after the change tests nothing.
- **It never changes the network.** A tool that both diagnoses and repairs has a reason to find things to repair.
- **Mechanics in code, judgment in prose.** Units, windows, medians and diffs are computed by tested code. What a finding means is left to the reader, or to an agent reading the bundled skill.

## Boundaries

- **It never writes to the controller.** There is no command, flag or credential that does. What that guarantee rests on, and what the tool does to protect your API key, is in [SECURITY.md](SECURITY.md).
- **Keep the local store private.** Capture scrubbing strips known credential fields (`x_passphrase`, device keys, VPN private configs, plus `[capture].scrub`) before writing to disk, and `uniscope migrate` keeps existing stores aligned with current schema and scrub rules — but MACs, SSIDs, hostnames, and unfamiliar vendor fields remain on disk unencrypted. Never share raw store archives, and review reports before publishing. See [SECURITY.md](SECURITY.md).
- **UniFi only.** Built exclusively for UniFi Network (`10.1+` on UniFi OS; verified on `10.5.67` through `11.1.61`). On Network `11.x` where the hourly report endpoints return HTTP 200 with no rows, `check` says so and falls back to rules that sample from snapshots. `collect --platform classic` supports the self-hosted controller path layout (fixture-tested; primary target is UniFi OS `10.1+`).
- **It owns observation and grading, not actuation.** [`unpoller`](https://github.com/unpoller/unpoller) exports metrics to dashboards; [`unifi-mcp`](https://github.com/sirkirby/unifi-mcp), [Terraform](https://github.com/ubiquiti-community/terraform-provider-unifi), or the Console UI apply changes while `uniscope` keeps the flight record and grades whether they worked.
- **CLI, JSON, and log are the public contract.** `src/lib.rs` is internal and may change between releases.

## Docs

| Page | What it covers |
|---|---|
| [`commands.md`](skills/uniscope/references/commands.md) | Every command, what it prints, and what each label means |
| [`rules/`](skills/uniscope/references/rules/README.md) | All 36 rules explained: RF/protocol mechanics, what `uniscope` checks, and best practices |
| [`symptoms.md`](skills/uniscope/references/symptoms.md) | From a complaint to the commands that test it |
| [`experiments.md`](skills/uniscope/references/experiments.md) | Predicting a change and grading it |
| [`config.md`](skills/uniscope/references/config.md) | Controller defaults, retention horizons, accepting a known condition, muting a field, moving a threshold |
| [`operations.md`](skills/uniscope/references/operations.md) | Collecting, scheduling, `doctor`, `migrate`, `prune`, and the macOS permission |
| [`SKILL.md`](skills/uniscope/SKILL.md) | The agent skill: how to reason with the output |
| [`ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Layers, the numbered invariants, the network surface, testing |
| [`SECURITY.md`](SECURITY.md) | What is protected, what is not, and how to report a problem |
| [`AGENTS.md`](AGENTS.md) | Working in this repository |

The first six are the skill's reference pages. They live under `skills/uniscope/references/` so that an installed skill carries them, and they are the documentation for people too.

## Development

```sh
./tools/gate.sh    # fmt, clippy -D warnings, cargo doc -D warnings, cargo test --locked, fixture redaction check
just --list        # optional task runner (build, release, test, lint, gate, docs-update, audit, package)
```

No `unsafe`, no `.unwrap()` outside tests, and a few invariants held by the type system (`Dbm − Dbm = Db`; a `Finding` cannot be built without evidence and a falsifier). Nine direct dependencies. `rust-toolchain.toml` pins Rust `1.94.0`.

The transcripts in this README and in the reference pages are generated. [`tests/doc_transcripts.rs`](tests/doc_transcripts.rs) builds a small log from a made-up controller (two access points and a morning of collection, nothing captured from a real network), runs the commands over it, and fails if a line differs from what the binary prints. To get the same log and try the commands yourself: `UNISCOPE_DEMO_DIR=/tmp/uniscope-demo cargo test --test doc_transcripts`, then add `--data-dir /tmp/uniscope-demo`.

Prior art: [`unpoller`](https://github.com/unpoller/unpoller) (session-API field map), [`unifly`](https://github.com/hyperb1iss/unifly) (dual-transport UniFi client), [`oxidized`](https://github.com/ytti/oxidized) (config archival), Juniper Mist's SLE taxonomy (fault checklist), and cellular SON literature (grade-then-revert loop).

## License

[MIT](LICENSE).
